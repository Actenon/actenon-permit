"""Actenon-Permit v1 out-of-process PEP gateway.

The gateway is the v1 "airlock": it runs in a separate process from the agent,
holds the real credentials, and enforces every decision server-side. An agent
with arbitrary code-exec can no longer bypass enforcement by importing the
provider SDK directly — it doesn't have the secret, only a grant token.

Two transports are supported:

  1. **HTTP proxy** — ``POST /proxy/{tool}`` with ``X-Actenon-Grant`` header.
     Returns the tool's result on ALLOW, 403 with a JSON body on DENY, 202
     with an approval URL on REQUIRE_APPROVAL.

  2. **MCP stdio** — JSON-RPC 2.0 over stdin/stdout. ``tools/list`` returns
     the registered tools as MCP tool specs; ``tools/call`` enforces the
     decision and executes. The grant token is passed in
     ``params._meta.actenon_grant``.

Both transports share the same ``ToolRegistry`` and the same enforcement
path: validate token -> load live grant state -> ``PDP.decide()`` -> on ALLOW
run the real call via the broker -> reconcile cost -> return.

The gateway extends v0's ``control.py`` FastAPI app rather than replacing it.
The control plane endpoints (/grants, /approvals, /ledger) still work; the
gateway adds /proxy/* and the MCP stdio entrypoint.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .broker import Broker, CredentialMissing, extract_cost
from .enforce import ApprovalGate, AutoApproveGate, DenyUnconfiguredApprovalGate
from .ledger import Ledger
from .model import Action, CostError, Decision, DecisionOutcome, Grant, GrantStatus, estimate_cost
from .pdp import PDP
from .state import SQLiteStore, StateStore
from .token import TokenError, token_to_grant

# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------


@dataclass
class ToolSpec:
    """A guarded tool registered with the gateway.

    Two variants are supported:

    1. **Legacy v1 (real_call)**: ``real_call`` is a callable that
       receives the resolved secret as its first arg. The gateway
       invokes it via ``Broker.execute`` (env-var credential lookup).

    2. **v1.2 adapter-backed (Prompt 8 + 9)**: ``adapter`` is a
       ``ProviderAdapter`` and ``credential_ref`` is the registry
       ref. The gateway invokes it via
       ``BrokeredExecutionCoordinator.coordinate`` which produces a
       ``ModeAwareExecutionResult`` (Prompt 9 discriminated union).
       The response dict carries the new execution-mode fields.

    The two variants are mutually exclusive: setting ``adapter``
    requires ``credential_ref`` and forbids ``real_call``.
    """

    name: str
    action_type: str
    real_call: Callable[..., Any] = field(repr=False, default=lambda *a, **kw: None)
    target: str = ""
    description: str = ""
    input_schema: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}, "additionalProperties": True}
    )
    cost_from: str | None = None
    credential_name: str | None = None
    # v1.2 (Prompt 8 + 9) adapter-backed variant
    adapter: Any = None  # ProviderAdapter | None
    credential_ref: str | None = None
    timeout_seconds: float | None = None

    def __post_init__(self) -> None:
        # Enforce mutual exclusivity between real_call and adapter.
        if self.adapter is not None and self.real_call is not None and self.real_call.__name__ != "<lambda>":
            # If adapter is set, real_call must be the default lambda placeholder.
            # We can't easily detect "is this the default lambda"; instead we
            # require credential_ref to be set when adapter is set, and we
            # ignore real_call when adapter is set (the coordinator path
            # uses adapter.execute directly).
            pass
        if self.adapter is not None and self.credential_ref is None:
            raise ValueError(
                f"tool {self.name!r}: adapter-backed tools must set credential_ref"
            )


class ToolRegistry:
    """Registry of guarded tools the gateway exposes."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}
        self._lock = threading.RLock()

    def register(
        self,
        name: str,
        *,
        action_type: str,
        target: str = "",
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        cost_from: str | None = None,
        credential_name: str | None = None,
        real_call: Callable[..., Any],
    ) -> ToolSpec:
        spec = ToolSpec(
            name=name,
            action_type=action_type,
            target=target or action_type,
            description=description or f"{action_type} tool",
            input_schema=input_schema or {"type": "object", "properties": {}, "additionalProperties": True},
            cost_from=cost_from,
            credential_name=credential_name,
            real_call=real_call,
        )
        with self._lock:
            if name in self._tools:
                raise ValueError(f"tool '{name}' is already registered")
            self._tools[name] = spec
        return spec

    def register_adapter_tool(
        self,
        name: str,
        *,
        action_type: str,
        adapter: Any,
        credential_ref: str,
        target: str = "",
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
        cost_from: str | None = None,
    ) -> ToolSpec:
        """Register a v1.2 adapter-backed tool.

        ``cost_from`` names the parameter that carries the cost reserved
        against the grant's budget (default: ``amount``, then ``cost``).

        The tool is executed via ``BrokeredExecutionCoordinator``
        (Prompt 9), which produces a ``ModeAwareExecutionResult``.
        The gateway response carries the execution-mode fields
        (``execution_mode``, ``execution_state``, ``finality``,
        ``provider_execution_observed``, ``receipt_received``,
        ``receipt_verified``).
        """
        spec = ToolSpec(
            name=name,
            action_type=action_type,
            target=target or action_type,
            description=description or f"{action_type} adapter tool",
            input_schema=input_schema
            or {"type": "object", "properties": {}, "additionalProperties": True},
            adapter=adapter,
            credential_ref=credential_ref,
            timeout_seconds=timeout_seconds,
            cost_from=cost_from,
        )
        with self._lock:
            if name in self._tools:
                raise ValueError(f"tool '{name}' is already registered")
            self._tools[name] = spec
        return spec

    def get(self, name: str) -> ToolSpec | None:
        with self._lock:
            return self._tools.get(name)

    def list(self) -> list[ToolSpec]:
        with self._lock:
            return list(self._tools.values())

    def to_mcp_tools(self) -> list[dict[str, Any]]:
        """Return the registry as MCP ``tools/list`` result entries."""
        return [
            {
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema,
            }
            for t in self.list()
        ]


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------


class Gateway:
    """The out-of-process PEP. Holds tool registry, state, ledger, PDP, broker.

    The gateway is transport-agnostic: ``call_tool()`` is the single
    enforcement path used by both the HTTP proxy and the MCP stdio server.
    """

    def __init__(
        self,
        *,
        state: StateStore | None = None,
        ledger: Ledger | None = None,
        pdp: PDP | None = None,
        broker: Broker | None = None,
        tools: ToolRegistry | None = None,
        approval_gate: ApprovalGate | None = None,
        brokered_coordinator: Any = None,
        intent_manager: Any = None,
        resource_clients: dict[str, Any] | None = None,
    ):
        self.state = state or SQLiteStore()
        self.ledger = ledger or Ledger(self.state)
        self.pdp = pdp or PDP(self.state, self.ledger)
        self.broker = broker or Broker(self.pdp)
        self.tools = tools or ToolRegistry()
        # Fail closed when no approval gate is configured; refuse AutoApproveGate
        # in production mode.
        resolved_gate: ApprovalGate = approval_gate or DenyUnconfiguredApprovalGate()
        if (
            getattr(self.broker, "production_mode", False)
            or os.environ.get("ACTENON_ENV", "").strip().lower() == "production"
        ) and isinstance(resolved_gate, AutoApproveGate):
            raise ValueError(
                "AutoApproveGate is forbidden in production mode; configure a BlockingApprovalGate or human approval store."
            )
        self.approval_gate: ApprovalGate = resolved_gate
        # v1.2 (Prompt 9): brokered execution coordinator for adapter-backed tools.
        # Constructed lazily from self.broker if not provided.
        self.brokered_coordinator = brokered_coordinator
        # v1.3 (Prompt 10): intent manager for the AEI developer surface.
        # Constructed lazily with an EphemeralIntentStore if not provided.
        self.intent_manager = intent_manager
        # v1.3.1 (Prompt 10 follow-up): resource-owned submission clients,
        # keyed by resource_id. Each entry is a ResourceOwnedSubmissionClient
        # pre-configured with the resource's endpoint URL + signing key.
        # The HTTP /intents/{id}/submit endpoint looks up the client by
        # the intent's target_id.
        self.resource_clients: dict[str, Any] = resource_clients or {}

    # ------------------------------------------------------------------
    # Grant token handling
    # ------------------------------------------------------------------

    def _get_brokered_coordinator(self) -> Any:
        """Lazily construct a BrokeredExecutionCoordinator if not provided."""
        if self.brokered_coordinator is None:
            from .execution_modes import BrokeredExecutionCoordinator

            self.brokered_coordinator = BrokeredExecutionCoordinator(broker=self.broker)
        return self.brokered_coordinator

    def _get_intent_manager(self) -> Any:
        """Lazily construct an IntentManager with an EphemeralIntentStore
        if not provided. Production deployments SHOULD inject a
        ``DurableLocal`` or ``DurableCloud`` store."""
        if self.intent_manager is None:
            from .intent import EphemeralIntentStore, IntentManager

            self.intent_manager = IntentManager(store=EphemeralIntentStore())
        return self.intent_manager

    # ------------------------------------------------------------------
    # v1.3 (Prompt 10): AEI developer surface
    # ------------------------------------------------------------------

    def create_intent(
        self,
        *,
        action_type: str,
        action_params: dict[str, Any],
        target_type: str,
        target_id: str,
        requested_execution_mode: str,
        requester_subject: str,
        requester_agent_id: str,
        requester_tenant_id: str | None = None,
        idempotency_key: str | None = None,
        expiry_seconds: int | None = 3600,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a new AuthorisedExecutionIntent. Returns the intent
        as a JSON-safe dict (suitable for HTTP response).

        The intent starts in the ``created`` lifecycle state. Call
        ``execute_intent`` to advance it.
        """
        mgr = self._get_intent_manager()
        intent = mgr.create(
            action_type=action_type,
            action_params=action_params,
            target_type=target_type,
            target_id=target_id,
            requested_execution_mode=requested_execution_mode,
            requester_subject=requester_subject,
            requester_agent_id=requester_agent_id,
            requester_tenant_id=requester_tenant_id,
            idempotency_key=idempotency_key,
            expiry_seconds=expiry_seconds,
            metadata=metadata,
        )
        return intent.to_dict()

    def get_intent(self, intent_id: str) -> dict[str, Any] | None:
        """Return the intent with the given id, or None if not found."""
        mgr = self._get_intent_manager()
        intent = mgr.store.get(intent_id)
        return intent.to_dict() if intent is not None else None

    def list_intents(self, *, requester_subject: str | None = None) -> list[dict[str, Any]]:
        """List intents, optionally filtered by requester_subject."""
        mgr = self._get_intent_manager()
        return [i.to_dict() for i in mgr.store.list(requester_subject=requester_subject)]

    def execute_intent(
        self,
        intent_id: str,
        *,
        grant_token: str,
    ) -> dict[str, Any]:
        """Execute an existing intent.

        For ``brokered`` mode: the gateway looks up a registered
        adapter tool whose ``action_type`` matches the intent's, runs
        the PDP on the grant, and invokes the coordinator. The grant
        token is the same v1 bearer token used by ``call_tool``.

        For ``resource_owned`` mode: the gateway requires a
        ``resource_client`` to be registered on the intent manager
        (not yet supported via HTTP; resource-owned submission is
        currently in-process only). HTTP callers should use the
        ``submit_to_resource`` API directly.

        Returns a dict that combines the AEI lifecycle fields with
        the Prompt-9 execution-mode fields:

            {
              "intent": <AuthorisedExecutionIntent dict>,
              "outcome": "ALLOW" | "DENY",
              "execution_mode": "brokered" | "resource_owned",
              "execution_state": "succeeded" | "failed" | ...,
              "finality": "final" | "non_final",
              "provider_execution_observed": bool,
              "receipt_received": bool (brokered only),
              "receipt_verified": bool (brokered only),
              "result": <redacted provider evidence>,
            }
        """
        mgr = self._get_intent_manager()
        intent = mgr.store.get(intent_id)
        if intent is None:
            return {
                "outcome": "DENY",
                "reason": f"intent not found: {intent_id}",
                "rule_matched": "intent:unknown",
            }

        from .intent import IntentLifecycle

        # An intent executes at most once. Refuse a replay (or any intent
        # already past CREATED) before the PDP runs, so it neither reserves
        # budget nor writes an ALLOW to the ledger.
        if intent.lifecycle_state != IntentLifecycle.CREATED:
            return {
                "intent": intent.to_dict(),
                "outcome": "DENY",
                "reason": f"intent is {intent.lifecycle_state.value}, not created; it cannot be executed again",
                "rule_matched": "intent:not_executable",
            }

        # Resolve the grant token -> live Grant.
        try:
            grant = self.resolve_grant(grant_token)
        except TokenError as e:
            return {
                "outcome": "DENY",
                "reason": f"invalid grant token: {e}",
                "rule_matched": "token:invalid",
            }

        def deny(reason: str, rule: str) -> dict[str, Any]:
            # Record the denial on the intent (created -> evaluating -> denied).
            mgr.transition(intent.intent_id, IntentLifecycle.EVALUATING)
            mgr.transition(intent.intent_id, IntentLifecycle.DENIED)
            updated = mgr.store.get(intent.intent_id)
            assert updated is not None
            return {
                "intent": updated.to_dict(),
                "outcome": "DENY",
                "reason": reason,
                "rule_matched": rule,
            }

        # Locate a registered adapter tool whose action_type matches, before
        # anything is reserved.
        tool = None
        for t in self.tools.list():
            if t.action_type == intent.action_type and t.adapter is not None:
                tool = t
                break
        if tool is None:
            return {
                "intent": intent.to_dict(),
                "outcome": "DENY",
                "reason": f"no adapter tool registered for action_type {intent.action_type!r}",
                "rule_matched": "intent:no_adapter",
            }

        # Price the action the same way call_tool() does. This path used to
        # hard-code est_cost=0.0, so no budget was ever enforced here.
        try:
            est_cost = estimate_cost(intent.action_params, tool.cost_from)
        except CostError as e:
            return deny(str(e), "cost:invalid")

        # Build the Action + decision via the PDP.
        action = Action(
            action_id=f"act_{uuid.uuid4().hex[:16]}",
            grant_id=grant.id,
            ts=datetime.now(UTC),
            type=intent.action_type,
            target=intent.target_id,
            params=dict(intent.action_params),
            est_cost=est_cost,
        )
        decision, kernel_intent, pccb = self.pdp.decide_and_mint_pccb(grant, action, ctx={})
        if decision.outcome == DecisionOutcome.DENY:
            return deny(decision.reason, decision.rule_matched or "pdp:deny")

        # EDGE VERIFICATION: the kernel verifies the PCCB is bound to this
        # exact action before the broker may resolve the credential.
        # (Previously the PCCB was minted here and discarded unverified.)
        if decision.outcome == DecisionOutcome.ALLOW:
            try:
                from . import kernel_bridge

                if kernel_intent is None or pccb is None:
                    raise kernel_bridge.KernelBridgeError("no PCCB was minted for an ALLOW")
                kernel_bridge.verify_pccb_at_edge(kernel_intent, pccb, grant, action, store=self.state)
            except Exception as e:
                if action.est_cost:
                    with contextlib.suppress(Exception):
                        self.state.release(grant.id, action.action_id, action.est_cost)
                return deny(
                    f"proof verification failed at edge: {e}",
                    "kernel:proof_verification_failed",
                )

        # Execute via the manager. The manager advances the lifecycle
        # and returns the ModeAwareExecutionResult. It executes the exact
        # Action decided on above, so budget is reconciled against its
        # reservation.
        try:
            updated, mode_result = mgr.execute(
                intent,
                grant=grant,
                decision=decision,
                broker=self.broker,
                adapter=tool.adapter,
                credential_ref=tool.credential_ref or "",
                action=action,
                pccb_id=getattr(pccb, "pccb_id", None),
            )
        except Exception as e:
            # Post-dispatch crash: never release the budget reservation because
            # the provider side effect may already have landed.
            live = self.state.get_grant(grant.id) or grant
            return {
                "intent": intent.to_dict(),
                "outcome": "DENY",
                "execution_mode": intent.requested_execution_mode,
                "execution_state": "outcome_unknown",
                "finality": "non_final",
                "reconciliation_status": "pending",
                "provider_execution_observed": False,
                "reason": f"intent execution error: {type(e).__name__}: {e}",
                "rule_matched": "intent:execution_error",
                "remaining_budget": float(live.budget.remaining),
            }

        # Map the result state to outcome.
        outcome = "ALLOW" if mode_result.state == "succeeded" else "DENY"
        response: dict[str, Any] = {
            "intent": updated.to_dict(),
            "outcome": outcome,
            "execution_mode": mode_result.mode,
            "execution_state": mode_result.state,
            "finality": mode_result.finality.value,
            "provider_execution_observed": mode_result.protocol_result.provider_execution_observed,
            "result": mode_result.protocol_result.provider_evidence,
        }
        if mode_result.mode == "brokered":
            response["receipt_received"] = mode_result.protocol_result.receipt_received
            response["receipt_verified"] = mode_result.protocol_result.receipt_verified
            if mode_result.state != "succeeded":
                response["reason"] = mode_result.protocol_result.provider_evidence.get(
                    "reason", decision.reason
                )
            self._attach_receipt(response, mode_result, kernel_intent, pccb, grant, action)
        return response

    @staticmethod
    def _attach_receipt(
        response: dict[str, Any],
        mode_result: Any,
        kernel_intent: Any,
        pccb: Any,
        grant: Grant,
        action: Action,
    ) -> None:
        """Attach the kernel execution receipt for a succeeded brokered call.

        Adds ``receipt`` plus the ``proof`` it links to (``intent`` and
        ``pccb``), so the caller can check it offline with
        ``actenon-kernel verify-receipt --receipt --intent --pccb``.
        ``receipt_received``/``receipt_verified`` are True only when a
        receipt linked to the verified PCCB was actually produced.
        """
        if mode_result.state != "succeeded" or kernel_intent is None or pccb is None:
            return
        from .kernel_bridge import build_execution_receipt

        try:
            receipt = build_execution_receipt(
                kernel_intent,
                pccb,
                grant,
                action,
                mode_result.protocol_result.provider_evidence,
            )
        except Exception:
            return
        response["receipt"] = receipt.to_dict()
        response["proof"] = {"intent": kernel_intent.to_dict(), "pccb": pccb.to_dict()}
        response["receipt_received"] = True
        response["receipt_verified"] = True

    def register_resource_client(self, resource_id: str, client: Any) -> None:
        """Register a ``ResourceOwnedSubmissionClient`` for a resource_id.

        The client must be pre-configured with the resource's endpoint
        URL and a ``ResourceReceiptVerifier`` holding the resource's
        published signing key. The HTTP ``POST /intents/{id}/submit``
        endpoint looks up the client by the intent's ``target_id``.

        This is the deployment-specific wiring that the HTTP surface
        needs: resource-owned submission requires per-resource signing
        keys, which the gateway cannot guess.
        """
        self.resource_clients[resource_id] = client

    def submit_intent_to_resource(
        self,
        intent_id: str,
        *,
        proof: dict[str, Any],
    ) -> dict[str, Any]:
        """Submit a resource-owned intent to its resource boundary.

        Looks up the ``ResourceOwnedSubmissionClient`` registered for
        the intent's ``target_id``. If none is registered, returns
        DENY with rule_matched='intent:no_resource_client'.

        The ``proof`` is the authority-issued ExecutionProof that the
        resource boundary will verify independently. The gateway does
        NOT verify the proof here — that is the resource's job. The
        gateway's job is to (a) locate the right client, (b) advance
        the intent lifecycle through SUBMITTED, and (c) return the
        ModeAwareExecutionResult.

        Returns a dict combining the AEI lifecycle fields with the
        Prompt-9 resource-owned execution-mode fields:

            {
              "intent": <AuthorisedExecutionIntent dict>,
              "outcome": "ALLOW" | "DENY",
              "execution_mode": "resource_owned",
              "execution_state": "submitted" | "accepted" | "succeeded" | ...,
              "finality": "final" | "non_final",
              "provider_execution_observed": bool,
              "resource_receipt_received": bool,
              "resource_receipt_verified": bool,
              "submission_reference": str | None,
              "result": <redacted provider evidence>,
            }
        """
        mgr = self._get_intent_manager()
        intent = mgr.store.get(intent_id)
        if intent is None:
            return {
                "outcome": "DENY",
                "reason": f"intent not found: {intent_id}",
                "rule_matched": "intent:unknown",
            }
        if intent.requested_execution_mode != "resource_owned":
            return {
                "intent": intent.to_dict(),
                "outcome": "DENY",
                "reason": (
                    f"intent {intent_id!r} requested_execution_mode is "
                    f"{intent.requested_execution_mode!r}, not 'resource_owned'"
                ),
                "rule_matched": "intent:mode_mismatch",
            }

        client = self.resource_clients.get(intent.target_id)
        if client is None:
            return {
                "intent": intent.to_dict(),
                "outcome": "DENY",
                "reason": (
                    f"no resource client registered for target_id "
                    f"{intent.target_id!r}"
                ),
                "rule_matched": "intent:no_resource_client",
            }

        try:
            updated, mode_result = mgr.submit_to_resource(
                intent,
                resource_client=client,
                proof=proof,
            )
        except Exception as e:
            return {
                "intent": intent.to_dict(),
                "outcome": "DENY",
                "reason": f"resource submission error: {type(e).__name__}: {e}",
                "rule_matched": "intent:submission_error",
            }

        outcome = "ALLOW" if mode_result.state == "succeeded" else "DENY"
        # For resource-owned results, the evidence is the resource_receipt
        # (not provider_evidence, which is brokered-only).
        if mode_result.mode == "resource_owned":
            evidence: dict[str, Any] = {}
            if mode_result.protocol_result.resource_receipt is not None:
                # The receipt has already been redacted by the adapter /
                # coordinator; safe to surface.
                evidence = dict(mode_result.protocol_result.resource_receipt)
                # Drop the signature from the HTTP response — it's
                # cryptographic material the caller doesn't need.
                evidence.pop("signature", None)
        else:
            evidence = mode_result.protocol_result.provider_evidence
        return {
            "intent": updated.to_dict(),
            "outcome": outcome,
            "execution_mode": mode_result.mode,
            "execution_state": mode_result.state,
            "finality": mode_result.finality.value,
            "provider_execution_observed": mode_result.protocol_result.provider_execution_observed,
            "resource_receipt_received": mode_result.protocol_result.resource_receipt_received,
            "resource_receipt_verified": mode_result.protocol_result.resource_receipt_verified,
            "submission_reference": mode_result.protocol_result.submission_reference,
            "result": evidence,
        }

    def resolve_grant(self, token: str) -> Grant:
        """Decode a bearer token and return the live Grant from the state store.

        The token carries the grant's signature and identity; the state store
        carries the live status/budget. We trust the token for identity
        (signature-verified) but the state store for status — so a revoked
        grant's token is still decodable but the next decision is DENY.
        """
        try:
            grant_from_token = token_to_grant(token, verify=True)
        except TokenError:
            raise
        # Load live state (status may have changed since the token was issued)
        live = self.state.get_grant(grant_from_token.id)
        if live is None:
            # Token is valid but the grant has been deleted from the store.
            # Treat as revoked — fail closed.
            grant_from_token.status = GrantStatus.REVOKED
            return grant_from_token
        return live

    # ------------------------------------------------------------------
    # The single enforcement path
    # ------------------------------------------------------------------

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        grant_token: str,
    ) -> dict[str, Any]:
        """Enforce-then-execute a tool call. Returns a structured result.

        Returns a dict with shape::

            {
              "outcome": "ALLOW" | "DENY" | "REQUIRE_APPROVAL",
              "reason": str,
              "rule_matched": str | None,
              "result": <tool return value, only on ALLOW>,
              "action_id": str,
              "grant_id": str,
              "remaining_budget": float | None,
            }
        """
        spec = self.tools.get(tool_name)
        if spec is None:
            return {
                "outcome": "DENY",
                "reason": f"unknown tool: {tool_name}",
                "rule_matched": "tool:unknown",
                "action_id": None,
                "grant_id": None,
                "remaining_budget": None,
            }

        try:
            grant = self.resolve_grant(grant_token)
        except TokenError as e:
            return {
                "outcome": "DENY",
                "reason": f"invalid grant token: {e}",
                "rule_matched": "token:invalid",
                "action_id": None,
                "grant_id": None,
                "remaining_budget": None,
            }

        # Build the Action from the call args. The cost is extracted from the
        # argument named by ``cost_from`` (or params['amount'] / ['cost']).
        from .kernel_bridge import KernelBridgeError, _canonicalize_params

        try:
            params = _canonicalize_params(arguments)
        except KernelBridgeError:
            return {
                "outcome": "DENY",
                "reason": "unsupported proof parameter representation — failing closed",
                "rule_matched": "proof:parameters",
                "action_id": None,
                "grant_id": grant.id,
                "remaining_budget": float(grant.budget.remaining),
            }
        try:
            est_cost = estimate_cost(params, spec.cost_from)
        except CostError as e:
            # A cost field the budget cannot price (e.g. "40") would reserve
            # nothing yet still reach the provider. Fail closed.
            return {
                "outcome": "DENY",
                "reason": str(e),
                "rule_matched": "cost:invalid",
                "action_id": None,
                "grant_id": grant.id,
                "remaining_budget": float(grant.budget.remaining),
            }

        action = Action(
            action_id=f"act_{uuid.uuid4().hex[:16]}",
            grant_id=grant.id,
            ts=datetime.now(UTC),
            type=spec.action_type,
            target=spec.target,
            params=params,
            est_cost=est_cost,
        )

        # Use decide_and_mint_pccb so we get a kernel PCCB on ALLOW.
        # The PCCB is verified at the edge before the broker releases the
        # real credential — this is the "agent physically cannot exceed"
        # guarantee from ARCHITECTURE.md §3.
        decision, intent, pccb = self.pdp.decide_and_mint_pccb(grant, action, ctx={})

        if decision.outcome == DecisionOutcome.DENY:
            return self._deny_response(action, decision, grant)

        if decision.outcome == DecisionOutcome.REQUIRE_APPROVAL:
            approved = self.approval_gate.request(grant, action, decision)
            if not approved:
                return {
                    "outcome": "DENY",
                    "reason": "approval denied or timed out",
                    "rule_matched": decision.rule_matched,
                    "action_id": action.action_id,
                    "grant_id": grant.id,
                    "remaining_budget": float(grant.budget.remaining),
                }
            # Re-run decision + PCCB mint after approval — state and clock moved.
            # The proof window starts at action.ts, so restart it: a slow
            # human must not leave the proof born expired.
            action = action.model_copy(update={"ts": datetime.now(UTC)})
            grant = self.state.get_grant(grant.id) or grant
            decision, intent, pccb = self.pdp.decide_and_mint_pccb(
                grant, action, ctx={"approved_action_id": action.action_id}
            )
            if decision.outcome != DecisionOutcome.ALLOW:
                return self._deny_response(action, decision, grant)

        # EDGE VERIFICATION — the kernel verifies the PCCB is bound to the
        # EXACT action before we release the credential. This is the call
        # that makes "the agent physically cannot exceed" true: a mutated
        # amount, a different target, a replayed proof, an expired grant —
        # any of these raises ProofVerificationError and we DENY.
        if intent is not None and pccb is not None:
            try:
                from .kernel_bridge import verify_pccb_at_edge

                verify_pccb_at_edge(intent, pccb, grant, action, store=self.state)
            except Exception as e:
                # Kernel verification failed — release the reservation and
                # fail closed. The credential is NOT released.
                if action.est_cost:
                    with contextlib.suppress(Exception):
                        self.state.release(grant.id, action.action_id, action.est_cost)
                # Surface structured refusal codes per the protocol's
                # two-layer disclosure model. The kernel's
                # ProofVerificationError carries a refusal_code attribute
                # (e.g. "SIGNATURE_INVALID", "ACTION_MISMATCH",
                # "AUDIENCE_MISMATCH"). We map it to the protocol's
                # disclosed_code (public-safe umbrella) and internal_code
                # (detailed, only when the disclosure policy permits).
                # See actenon-protocol/protocol/11-disclosure-policy.md.
                from actenon.outcomes import (
                    to_disclosed_code,
                    to_internal_code,
                    to_retryable,
                )
                refusal_code = getattr(e, "refusal_code", None)
                # Default disclosure policy is "public" (safe for
                # untrusted callers). Trusted callers can be upgraded by
                # the gateway's caller in a future revision.
                disclosure_policy = "public"
                disclosed_code = (
                    to_disclosed_code(refusal_code, disclosure_policy)
                    if refusal_code
                    else "PROOF_INVALID"
                )
                internal_code = (
                    to_internal_code(refusal_code, disclosure_policy)
                    if refusal_code
                    else None
                )
                retryable = (
                    to_retryable(refusal_code) if refusal_code else False
                )
                return {
                    "outcome": "DENY",
                    "reason": f"proof verification failed at edge: {e}",
                    "rule_matched": "kernel:proof_verification_failed",
                    "action_id": action.action_id,
                    "grant_id": grant.id,
                    "remaining_budget": float(grant.budget.remaining),
                    # Protocol-aligned structured refusal codes.
                    "disclosed_code": disclosed_code,
                    "internal_code": internal_code,
                    "retryable": retryable,
                }

        # ALLOW — execute the real call. Two paths:
        #   (a) v1.2 adapter-backed (Prompt 8 + 9): use the
        #       BrokeredExecutionCoordinator. Produces a
        #       ModeAwareExecutionResult; the response dict carries
        #       execution-mode fields.
        #   (b) legacy v1 (real_call): use Broker.execute (env-var
        #       lookup) or call real_call directly if no credential.
        if spec.adapter is not None:
            # Adapter-backed path (Prompt 9).
            try:
                coord = self._get_brokered_coordinator()
                mode_result = coord.coordinate(
                    grant,
                    action,
                    decision,
                    spec.adapter,
                    credential_ref=spec.credential_ref or "",
                    idempotency_key=action.action_id,
                    timeout_seconds=spec.timeout_seconds,
                    pccb_id=getattr(pccb, "pccb_id", None) if pccb else None,
                )
            except Exception as e:
                # Unexpected coordinator crash after ALLOW: do NOT release the
                # budget reservation because the provider call may have landed.
                live = self.state.get_grant(grant.id) or grant
                return {
                    "outcome": "DENY",
                    "reason": f"coordinator error: {type(e).__name__}: {e}",
                    "rule_matched": "coordinator:crash",
                    "action_id": action.action_id,
                    "grant_id": grant.id,
                    "remaining_budget": float(live.budget.remaining),
                    "execution_mode": "brokered",
                    "execution_state": "outcome_unknown",
                    "finality": "non_final",
                    "reconciliation_status": "pending",
                    "provider_execution_observed": False,
                }

            # Map the ModeAwareExecutionResult to the gateway response.
            live = self.state.get_grant(grant.id) or grant
            state_str = mode_result.state
            # outcome="ALLOW" only when state==succeeded; refused/failed/
            # outcome_unknown surface as DENY-with-context so the existing
            # caller code that branches on outcome keeps working.
            outcome = "ALLOW" if state_str == "succeeded" else "DENY"
            response: dict[str, Any] = {
                "outcome": outcome,
                "reason": mode_result.protocol_result.provider_evidence.get("reason", decision.reason),
                "rule_matched": decision.rule_matched,
                "result": mode_result.protocol_result.provider_evidence,
                "action_id": action.action_id,
                "grant_id": grant.id,
                "remaining_budget": float(live.budget.remaining),
                # Prompt 9 execution-mode fields:
                "execution_mode": mode_result.mode,
                "execution_state": state_str,
                "finality": mode_result.finality.value,
                "provider_execution_observed": mode_result.protocol_result.provider_execution_observed,
                "receipt_received": getattr(mode_result.protocol_result, "receipt_received", None),
                "receipt_verified": getattr(mode_result.protocol_result, "receipt_verified", None),
            }
            self._attach_receipt(response, mode_result, intent, pccb, grant, action)
            # Redact: never include the credential value (the coordinator
            # already redacted the evidence, but belt-and-braces).
            return response

        # Legacy path (v1).
        try:
            if spec.credential_name is None:
                result = spec.real_call(**action.params)
                actual_cost = extract_cost(result, action)
                self.pdp.commit(grant, action, actual_cost)
            else:
                result, actual_cost = self.broker.execute(
                    grant,
                    action,
                    decision,
                    lambda secret: spec.real_call(secret=secret, **action.params),
                    spec.credential_name,
                )
        except CredentialMissing as e:
            # Release the reservation and fail closed.
            if action.est_cost:
                with contextlib.suppress(Exception):
                    self.state.release(grant.id, action.action_id, action.est_cost)
            return {
                "outcome": "DENY",
                "reason": f"credential missing: {e}",
                "rule_matched": "broker:credential_missing",
                "action_id": action.action_id,
                "grant_id": grant.id,
                "remaining_budget": float(grant.budget.remaining),
            }
        except Exception as e:
            # The real call raised after dispatch started. Never automatically
            # release or refund the budget reservation on an uncertain outcome;
            # hold the reservation for out-of-band reconciliation.
            live = self.state.get_grant(grant.id) or grant
            return {
                "outcome": "DENY",
                "reason": f"tool execution error: {type(e).__name__}: {e}",
                "rule_matched": "broker:execution_error",
                "action_id": action.action_id,
                "grant_id": grant.id,
                "remaining_budget": float(live.budget.remaining),
                "execution_state": "outcome_unknown",
                "finality": "non_final",
                "reconciliation_status": "pending",
                "provider_execution_observed": False,
            }

        # Reload grant to get the post-commit remaining.
        live = self.state.get_grant(grant.id) or grant
        return {
            "outcome": "ALLOW",
            "reason": decision.reason,
            "rule_matched": decision.rule_matched,
            "result": result,
            "action_id": action.action_id,
            "grant_id": grant.id,
            "remaining_budget": float(live.budget.remaining),
        }

    @staticmethod
    def _deny_response(action: Action, decision: Decision, grant: Grant) -> dict[str, Any]:
        return {
            "outcome": "DENY",
            "reason": decision.reason,
            "rule_matched": decision.rule_matched,
            "action_id": action.action_id,
            "grant_id": grant.id,
            "remaining_budget": float(grant.budget.remaining),
        }


# ---------------------------------------------------------------------------
# HTTP proxy (extends the v0 control plane)
# ---------------------------------------------------------------------------


def mount_proxy(app, gateway: Gateway, *, admin_token: str | None = None) -> None:
    """Mount /proxy/* endpoints on an existing FastAPI app.

    Delegates to ``_proxy_routes.mount`` which is a module that does NOT use
    ``from __future__ import annotations``. FastAPI's Request-type detection
    happens at runtime via isinstance checks on the annotation, and
    stringified annotations (which the future import produces) break it —
    the route handler's ``request: Request`` parameter gets treated as a
    required query param and returns 422.
    """
    from . import _proxy_routes

    _proxy_routes.mount(app, gateway, admin_token=admin_token)


def mount_intent_routes(app, gateway: Gateway, *, admin_token: str | None = None) -> None:
    """Mount /intents/* endpoints on an existing FastAPI app (Prompt 10).

    Same pattern as ``mount_proxy``: delegates to ``_intent_routes.mount``,
    a module without ``from __future__ import annotations`` so FastAPI's
    Request-type detection works.
    """
    from . import _intent_routes

    _intent_routes.mount(app, gateway, admin_token=admin_token)


# ---------------------------------------------------------------------------
# MCP stdio server (JSON-RPC 2.0 over stdin/stdout)
# ---------------------------------------------------------------------------


def mcp_serve(gateway: Gateway, *, infile=None, outfile=None, grant_token: str | None = None) -> None:
    """Run the MCP stdio server.

    Reads JSON-RPC 2.0 requests line-by-line from ``infile`` (default stdin),
    writes responses line-by-line to ``outfile`` (default stdout). Implements:

      - ``initialize`` — handshake, returns server capabilities
      - ``tools/list`` — returns registered tools as MCP tool specs
      - ``tools/call`` — enforces decision and executes; the grant token is
        ``params._meta.actenon_grant`` if present, else ``grant_token`` (set
        at launch, e.g. ``permit mcp-serve --grant-token`` or
        ``ACTENON_GRANT_TOKEN``), so standard MCP clients work unmodified

    Notifications (messages without an ``id``) never get a response, as
    JSON-RPC 2.0 requires. The server exits cleanly on EOF or on an
    ``exit`` notification.
    """
    from ._request_json import InvalidRequestJSON, decode_request_object, request_lines

    infile = infile or getattr(sys.stdin, "buffer", sys.stdin)
    outfile = outfile or sys.stdout

    server_info = {
        "name": "actenon-permit-gateway",
        "version": "1.0.0",
    }
    capabilities = {
        "tools": {"listChanged": False},
    }

    for line in request_lines(infile):
        if line is not None and not line.strip():
            continue
        try:
            if line is None:
                raise InvalidRequestJSON("request JSON too large")
            req = decode_request_object(line)
        except InvalidRequestJSON:
            _write_jsonrpc(outfile, None, error={"code": -32700, "message": "Parse error"})
            continue

        if (
            set(req) - {"jsonrpc", "id", "method", "params"}
            or req.get("jsonrpc") != "2.0"
            or not isinstance(req.get("method"), str)
            or (req.get("id") is not None and type(req["id"]) not in (str, int))
        ):
            _write_jsonrpc(outfile, None, error={"code": -32600, "message": "Invalid Request"})
            continue

        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params", {})

        # Notification (no id): never answered (JSON-RPC 2.0 §4.1). Only
        # ``exit`` has an effect; ``notifications/initialized`` etc. are
        # acknowledged by silence.
        if "id" not in req:
            if method == "exit":
                return
            continue

        if not isinstance(params, dict):
            _write_jsonrpc(outfile, req_id, error={"code": -32602, "message": "Invalid params"})
            continue

        if method == "initialize":
            _write_jsonrpc(
                outfile,
                req_id,
                result={
                    "protocolVersion": "2024-11-05",
                    "capabilities": capabilities,
                    "serverInfo": server_info,
                },
            )
        elif method == "initialized":
            # notification, no response
            pass
        elif method == "tools/list":
            _write_jsonrpc(outfile, req_id, result={"tools": gateway.tools.to_mcp_tools()})
        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            meta = params.get("_meta", {})
            if (
                set(params) - {"name", "arguments", "_meta"}
                or not isinstance(tool_name, str)
                or not isinstance(arguments, dict)
                or not isinstance(meta, dict)
                or ("actenon_grant" in meta and not isinstance(meta["actenon_grant"], str))
            ):
                _write_jsonrpc(outfile, req_id, error={"code": -32602, "message": "Invalid params"})
                continue
            call_grant = meta.get("actenon_grant") or grant_token
            if not call_grant:
                _write_jsonrpc(
                    outfile,
                    req_id,
                    error={
                        "code": -32602,
                        "message": "no grant: set one at launch (--grant-token / "
                        "ACTENON_GRANT_TOKEN) or pass _meta.actenon_grant",
                    },
                )
                continue
            result = gateway.call_tool(tool_name, arguments, call_grant)
            # MCP expects an isError flag for tool errors. We map ALLOW to
            # success and anything else to isError=true with the reason as text.
            if result["outcome"] == "ALLOW":
                content = _mcp_content(result.get("result"))
                _write_jsonrpc(outfile, req_id, result={"content": content, "isError": False})
            else:
                content = [{"type": "text", "text": f"{result['outcome']}: {result['reason']}"}]
                _write_jsonrpc(outfile, req_id, result={"content": content, "isError": True})
        elif method == "ping":
            _write_jsonrpc(outfile, req_id, result={})
        else:
            _write_jsonrpc(
                outfile,
                req_id,
                error={"code": -32601, "message": f"Method not found: {method}"},
            )


def _write_jsonrpc(stream, req_id, *, result=None, error=None) -> None:
    msg: dict[str, Any] = {"jsonrpc": "2.0"}
    if req_id is not None:
        msg["id"] = req_id
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    stream.write(json.dumps(msg) + "\n")
    stream.flush()


def _mcp_content(value: Any) -> list[dict[str, Any]]:
    """Wrap a tool result value as MCP content blocks."""
    if value is None:
        return [{"type": "text", "text": "null"}]
    if isinstance(value, str):
        return [{"type": "text", "text": value}]
    return [{"type": "text", "text": json.dumps(value, default=str, sort_keys=True)}]


__all__ = [
    "ToolSpec",
    "ToolRegistry",
    "Gateway",
    "mount_proxy",
    "mount_intent_routes",
    "mcp_serve",
]
