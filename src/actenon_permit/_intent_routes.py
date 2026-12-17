"""Actenon-Permit v1.3 HTTP routes for the AEI developer surface (Prompt 10).

This module is deliberately separate from ``gateway.py`` for the same
reason ``_proxy_routes.py`` is: it MUST NOT use
``from __future__ import annotations``. FastAPI's Request-type
detection happens at runtime via isinstance checks on the parameter
annotation, and stringified annotations break it.

Endpoints:

  POST /intents                    create a new AEI
  GET  /intents                    list intents (optional ?requester_subject=)
  GET  /intents/{intent_id}        get a single intent
  POST /intents/{intent_id}/execute   execute an intent (requires X-Actenon-Grant header)

The execute endpoint is brokered-only via HTTP. Resource-owned
submission requires a ``ResourceOwnedSubmissionClient`` configured
with the resource's signing key, which is deployment-specific and
not exposed via the generic HTTP surface. HTTP callers should use
``submit_to_resource`` directly (in-process) or wire their own
endpoint.
"""

from typing import Any

from fastapi import Depends, Request
from fastapi.responses import JSONResponse

from ._request_json import InvalidRequestJSON, read_request_object
from .gateway import Gateway


def mount(app, gateway: Gateway, *, admin_token: str | None = None) -> None:
    """Mount /intents/* endpoints on the given FastAPI app."""
    from .control import _admin_guard

    admin = [Depends(_admin_guard(admin_token))]

    @app.post("/intents", dependencies=admin)
    async def create_intent(request: Request) -> JSONResponse:
        try:
            body = await read_request_object(request)
        except InvalidRequestJSON:
            return JSONResponse(
                status_code=400,
                content={"error": "unsupported request JSON object"},
            )

        # Required fields.
        required = (
            "action_type",
            "action_params",
            "target_type",
            "target_id",
            "requested_execution_mode",
            "requester_subject",
            "requester_agent_id",
        )
        allowed = set(required) | {
            "requester_tenant_id", "idempotency_key", "expiry_seconds", "metadata",
        }
        if set(body) - allowed:
            return JSONResponse(status_code=400, content={"error": "unknown intent field"})
        for field in required:
            if field not in body:
                return JSONResponse(
                    status_code=422,
                    content={"error": f"missing required field: {field}"},
                )
        if (
            any(not isinstance(body[field], str) for field in required if field != "action_params")
            or not isinstance(body["action_params"], dict)
            or any(
                body.get(field) is not None and not isinstance(body[field], str)
                for field in ("requester_tenant_id", "idempotency_key")
            )
            or ("expiry_seconds" in body and type(body["expiry_seconds"]) is not int)
            or (body.get("metadata") is not None and not isinstance(body["metadata"], dict))
        ):
            return JSONResponse(status_code=422, content={"error": "invalid intent field type"})

        try:
            intent = gateway.create_intent(
                action_type=body["action_type"],
                action_params=body["action_params"],
                target_type=body["target_type"],
                target_id=body["target_id"],
                requested_execution_mode=body["requested_execution_mode"],
                requester_subject=body["requester_subject"],
                requester_agent_id=body["requester_agent_id"],
                requester_tenant_id=body.get("requester_tenant_id"),
                idempotency_key=body.get("idempotency_key"),
                expiry_seconds=body.get("expiry_seconds", 3600),
                metadata=body.get("metadata"),
            )
        except ValueError as e:
            return JSONResponse(status_code=422, content={"error": str(e)})
        except Exception as e:  # noqa: BLE001 - surface as 400
            return JSONResponse(
                status_code=400,
                content={"error": f"{type(e).__name__}: {e}"},
            )
        return JSONResponse(status_code=201, content=intent)

    @app.get("/intents", dependencies=admin)
    def list_intents(requester_subject: str | None = None) -> dict[str, Any]:
        intents = gateway.list_intents(requester_subject=requester_subject)
        return {"intents": intents, "count": len(intents)}

    @app.get("/intents/{intent_id}", dependencies=admin)
    def get_intent(intent_id: str) -> JSONResponse:
        intent = gateway.get_intent(intent_id)
        if intent is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"intent not found: {intent_id}"},
            )
        return JSONResponse(status_code=200, content=intent)

    @app.post("/intents/{intent_id}/execute")
    async def execute_intent(intent_id: str, request: Request) -> JSONResponse:
        grant_token = request.headers.get("x-actenon-grant")
        if not grant_token:
            return JSONResponse(
                status_code=401,
                content={
                    "outcome": "DENY",
                    "reason": "missing X-Actenon-Grant header",
                },
            )
        # No execution overrides are implemented. Preserve an absent body,
        # but never accept malformed or silently ignored supplied fields.
        try:
            body = await read_request_object(request, allow_empty=True)
        except InvalidRequestJSON:
            return JSONResponse(status_code=400, content={"outcome": "DENY", "reason": "unsupported request JSON object"})
        if body:
            return JSONResponse(status_code=400, content={"outcome": "DENY", "reason": "execution overrides are not supported"})

        result = gateway.execute_intent(intent_id, grant_token=grant_token)
        outcome = result.get("outcome", "DENY")
        status = {"ALLOW": 200, "DENY": 403, "REQUIRE_APPROVAL": 202}.get(outcome, 500)
        return JSONResponse(content=result, status_code=status)

    @app.post("/intents/{intent_id}/submit")
    async def submit_intent(intent_id: str, request: Request) -> JSONResponse:
        """Submit a resource-owned intent to its resource boundary.

        The request body MUST contain a ``proof`` field: the
        authority-issued ExecutionProof that the resource boundary
        will verify independently. The gateway does NOT verify the
        proof; the resource does.

        No X-Actenon-Grant header is required for this endpoint —
        resource-owned mode does not use a Permit grant. The proof
        IS the authority. The resource boundary verifies it using
        its own Kernel deployment.

        The gateway looks up the ``ResourceOwnedSubmissionClient``
        registered for the intent's ``target_id``. If none is
        registered, returns DENY with rule_matched='intent:no_resource_client'.
        """
        try:
            body = await read_request_object(request)
        except InvalidRequestJSON:
            return JSONResponse(
                status_code=400,
                content={"error": "unsupported request JSON object"},
            )
        if set(body) - {"proof"}:
            return JSONResponse(status_code=400, content={"error": "unknown submission field"})
        proof = body.get("proof")
        if not isinstance(proof, dict):
            return JSONResponse(
                status_code=422,
                content={"error": "missing or invalid 'proof' field (must be a JSON object)"},
            )

        result = gateway.submit_intent_to_resource(intent_id, proof=proof)
        outcome = result.get("outcome", "DENY")
        # For resource-owned submission, "submitted" and "accepted" are
        # non-final but NOT failures. We return 202 (Accepted) for those
        # to signal "we got it but the outcome is pending". 200 for
        # succeeded, 403 for refused/failed/mode_mismatch/no_client.
        if outcome == "ALLOW":
            status = 200
        else:
            state = result.get("execution_state")
            status = 202 if state in ("submitted", "accepted", "outcome_unknown") else 403
        return JSONResponse(content=result, status_code=status)
