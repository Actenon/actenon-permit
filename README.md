# Actenon-Permit

The grant, policy and credential-broker library that [`actenon-airlock`](https://github.com/Actenon/actenon-airlock) calls.
It is a lower-level layer, not the place to start. To evaluate Actenon, start with
[`actenon-scan`](https://github.com/Actenon/actenon-scan) (step 1), then Airlock (step 2).

```bash
git clone https://github.com/Actenon/actenon-permit && cd actenon-permit
uv sync --locked --extra dev
uv run actenon demo
```

The `actenon` command is in this 2.0.0rc1 source candidate. The PyPI release (1.4.0) installs only `permit`.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
<!-- PYTHON-BADGE:START -->
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
<!-- PYTHON-BADGE:END -->
[![PyPI: actenon-permit](https://img.shields.io/pypi/v/actenon-permit?label=PyPI%20%C2%B7%20Python%20SDK)](https://pypi.org/project/actenon-permit/)
[![npm: @actenon/sdk](https://img.shields.io/npm/v/@actenon/sdk?label=npm%20%C2%B7%20TypeScript%20SDK)](https://www.npmjs.com/package/@actenon/sdk)
[![Grant v1.0](https://img.shields.io/badge/Grant%20Spec-v1.0-success.svg)](SPEC.md)
[![Boundary Kit](https://img.shields.io/badge/Boundary%20Kit-auto--discovery-orange.svg)](#boundary-kit--resource-boundary-protection-in-3-commands)
[![CI](https://github.com/Actenon/actenon-permit/actions/workflows/ci.yml/badge.svg)](https://github.com/Actenon/actenon-permit/actions/workflows/ci.yml)
[![claims: machine-verified](https://img.shields.io/github/actions/workflow/status/Actenon/actenon-permit/verify-claims.yml?branch=main&label=claims%3A%20machine-verified)](https://github.com/Actenon/actenon-permit/actions/workflows/verify-claims.yml)
[![Code style: ruff](https://img.shields.io/badge/Code%20style-ruff-black.svg)](https://docs.astral.sh/ruff/)
[![No Cloud required](https://img.shields.io/badge/Cloud-not%20required-2ea44f.svg)](#independence)

### Every claim above is machine-verified

The `claims: machine-verified` badge links to a CI gate
([`verify-claims.yml`](.github/workflows/verify-claims.yml)) that fails on
every PR, push to `main`, and once a day if any factual claim this README
makes about the package stops being true:

- **Install commands** — every `pip install` / `npm install` in this README
  is resolved against the live registry; the Python version badge is
  generated, not hand-edited.
- **The ecosystem table** — rendered from the protocol's `ecosystem.yaml`,
  never hand-edited.
- **The protocol pin** — `actenon-protocol>=1.1.0` is asserted from
  `pyproject.toml`, so the wire-contract compatibility claim cannot silently
  drift.
- **The plain-install promise** — a plain install followed by `pytest`
  works out of the box, because the deps that make that true are
  machine-checked as runtime deps, not dev-only.

If a claim drifts, the badge goes red before a human notices.

---

## The Actenon ecosystem

Permit is one of the independent repositories that together close the **execution gap** — the gap between *upstream authorization* and the *execution edge* that actually performs a consequential side effect.

<!-- ECOSYSTEM-TABLE:START -->
| Repository | Role | Depends on | Packages |
|---|---|---|---|
| **`actenon-scan`** | Step 1 — free static scanner: finds agent tools that reach consequential actions without a guard | — | `actenon-scan` (PyPI) |
| **`actenon-airlock`** | Step 2 — runtime boundary: credentials held by a supervisor outside the agent's container; signed receipts | `actenon-scan`, `actenon-permit`, `actenon-kernel`, `actenon-protocol` | [repo](https://github.com/Actenon/actenon-airlock) |
| **`actenon-permit`** ← you are here | Internal layer — grant and policy library that Airlock calls; not an entry point | `actenon-kernel`, `actenon-protocol` | `actenon-permit` (PyPI) · `@actenon/sdk` (npm) |
| **`actenon-kernel`** | Internal layer — verifies a proof against the exact action before a side effect | `actenon-protocol` | `actenon-kernel` (PyPI) |
| **`actenon-protocol`** | Internal spec — wire formats for proofs, receipts and refusals | — | `actenon-protocol` (PyPI) · `@actenon/protocol-types` (npm) |
| **`sdk-go`** | Go verifier SDK — protected-endpoint proof verification in Go | `actenon-protocol` | [repo](https://github.com/Actenon/sdk-go) |
| **`sdk-rust`** | Rust verifier SDK — protected-endpoint proof verification in Rust | `actenon-protocol` | [repo](https://github.com/Actenon/sdk-rust) |

**Optional:** `actenon-cloud` — a managed control plane (private repository, not publicly available). Not required by any component above; every capability in this ecosystem works without it.
<!-- ECOSYSTEM-TABLE:END -->

Permit is the layer Airlock uses to turn approved powers into grants and decisions. Use it directly only if you are building your own enforcement point. It runs **without Cloud** — the `Actenon.local()` SDK constructor gives you an in-process gateway with every feature below, no login, no API key, no hosted account.

---

## Grants and Proofs — two layers, two trust boundaries

Permit sits between the agent and the Kernel. It uses **two distinct
cryptographic artefacts** because they serve two distinct trust boundaries.
Understanding the difference is the key to understanding the ecosystem.

| | **Grant** | **PCCB** (Proof of Constrained Conditional Brokered execution) |
|---|---|---|
| **Issued by** | Permit (the authority broker) | The Kernel (the verifier) |
| **Held by** | The agent (transported as a bearer token) | The protected edge (verified once, then consumed) |
| **Trust boundary** | Inside the control plane — the agent and the broker share a trust domain | Across trust boundaries — the resource verifies a proof it did not issue |
| **Signing scheme** | HMAC-SHA256. Symmetric because the **verifier is the issuer** — the broker that minted the Grant is the same component that checks it at decision time. | Ed25519 (asymmetric) once a keypair is configured with `permit init-keys` (or `ACTENON_ED25519_KEY_FILE`): the resource verifies using the issuer's public key and does not hold the signing secret. Without a keypair, PCCBs fall back to the kernel's HMAC-SHA256 dev signer (development only). |
| **Bound to** | A scope, budget, rate, expiry, and revocation status — *who is allowed to ask for what, up to what limit* | A specific action hash, target, audience, tenant, subject, parameters, nonce, and time window — *this exact action, this exact time, once* |
| **Lifetime** | Long-lived (minutes to hours), reusable across many actions | Single-use, consumed on first verification |
| **Revocation** | Instant (`status=revoked`); next decision is `DENY` | Not revocable individually (single-use); issuer key revocation is handled by the Kernel's 5-state key lifecycle |

**Why two schemes?** A Grant is an *internal capability token* — the broker
that issues it is the same broker that verifies it, so a symmetric HMAC is
sufficient and keeps the token compact for HTTP/MCP transport. A PCCB
*crosses a trust boundary* — the protected resource must verify it without
holding the issuer's signing secret, so it requires asymmetric (Ed25519)
signatures. This is the same reason JWT access tokens are often HMAC-signed
by the authorization server while cross-service proof tokens are
asymmetrically signed.

**How they relate:** When the PDP returns `ALLOW`, Permit asks the Kernel to
mint a PCCB bound to the *exact* Action Intent (same action name, same
target, same parameters hash, same audience, single-use nonce). The Grant
authorised the *category* of action; the PCCB authorises *this specific
execution*. The broker only resolves the real credential after the PCCB is
verified at the edge — and the PCCB is consumed, so it cannot be replayed.

Read the canonical problem statement in
[`actenon-kernel/docs/THE_EXECUTION_GAP.md`](https://github.com/Actenon/actenon-kernel/blob/main/docs/THE_EXECUTION_GAP.md).

Airlock compiles each Scan-named power into `Grant.scopes.allow` and asks this
PDP to decide. The grant HMAC covers that authority and stays valid after
reservation and revocation; a proof names the one concrete capability the PDP
allowed. The pin Airlock should use, and the fail-closed rules for unknown
capabilities, are in
[`docs/CAPABILITY_PROVENANCE.md`](docs/CAPABILITY_PROVENANCE.md).

---

## What this is

Permit is the authority-broker library underneath Airlock. It:

- **Issues signed grants** — capability tokens that are scoped, bounded (currency + spend cap + rate limit), expiring, revocable, and attenuable (UCAN-style sub-grants that can never exceed the parent on any dimension). Signed with HMAC-SHA256 over canonical JSON.
- **Runs the PDP** (Policy Decision Point) — deterministic `ALLOW` / `DENY` / `REQUIRE_APPROVAL` decisions per action, with structured reason codes.
- **Enforces budget, rate, scope, expiry, and approval rules** at decision time, atomically and race-free.
- **Runs the credential broker** — resolves credentials server-side, never gives them to the agent, supports 5 pluggable credential providers (static env, file, OIDC, cloud-secret-reference, custom callable).
- **Ships provider adapters** — starting with a reference `GitHubAdapter` (issue.create, issue.comment, branch.create, pr.open) with strict parameter validation, redaction, idempotency, and reconciliation.
- **Provides the Python SDK, TypeScript SDK, unified CLI, and Boundary Kit** — four first-class surfaces, all usable without Cloud.

Permit runs **without Cloud**. The `Actenon.local()` SDK constructor creates an in-process gateway with all of the above. You can build, test, and ship a protected agent without ever signing up for anything.

## Why it exists

The execution gap is not closed by authentication, policy, approval, or audit alone — those are all upstream controls. Permit is the layer that **binds an upstream decision to a specific execution edge** by:

1. Issuing a **Grant** that is narrow (scoped action types), bounded (budget + rate), expiring (absolute `expires_at`), and revocable (instant `status=revoked`).
2. MINTING a **PCCB** (via the Kernel) bound to the *exact* Action Intent — same action name, same target, same tenant, same subject, same audience, same parameters hash, same time window, single-use nonce.
3. Verifying that PCCB at the **protected endpoint** before any side effect.
4. **Brokering the credential** only after verification passes — the agent never sees the raw secret.
5. Emitting a canonical **Receipt** or **Refusal** that is independently verifiable.

The agent walks away with a Receipt it could not forge; the protected endpoint walks away with proof it actually verified; the auditor walks away with a hash-chained evidence trail. Read the canonical problem statement in [`actenon-kernel/docs/THE_EXECUTION_GAP.md`](https://github.com/Actenon/actenon-kernel/blob/main/docs/THE_EXECUTION_GAP.md).

## Install

Python 3.10+ for the Kernel alone. The full stack including Permit requires 3.11+.

```bash
pip install actenon-permit              # PyPI 1.4.0: Python SDK + `permit` CLI (see note below)
npm install @actenon/sdk                # TypeScript SDK v1.4.0 — discriminated result types, receipt verification, protocol parity with Python
```

> **Release note:** these registry commands install the previous public release, not this source candidate. This branch consolidates Permit 2.0 with Protocol 1.5 and Kernel 1.3; those dependency versions are not yet all published. To test the candidate from this checkout, run `uv sync --locked --extra dev` so the frozen coordinated dependencies are used. Plain `pip install .` requires the candidate constraint file until those dependencies are published. See [consolidation evidence](docs/ECOSYSTEM_CONSOLIDATION.md).

## Hero quickstart (6 lines)

```python
from actenon_permit import Actenon, GitHubAdapter

client = Actenon.local(agent_id="my-agent", scopes=["github.issue.create"])
client.register_credential("GITHUB_TOKEN", "ghp_YOUR_TOKEN")
client.register_adapter_tool("github_issue",
    action_type="github.issue.create",
    adapter=GitHubAdapter(test_mode=True),
    credential_ref="GITHUB_TOKEN", target="github")

intent = client.authorised_execution_intents.create(
    action="github.issue.create", target="github",
    parameters={"owner": "Actenon", "repo": "example", "title": "Hello"})
result = intent.execute()
print(f"{result.state}  {result.finality}")   # succeeded  final
```

**The agent never sees the GitHub token.** The broker resolves it internally and passes it only to the adapter, only after the Kernel verifies the proof, only for the exact action bound to that proof, only once.

### TypeScript quickstart (parity with Python)

```typescript
import { Actenon } from "@actenon/sdk";

const client = Actenon.cloud({
  baseUrl: "http://localhost:7780",
  grantToken: "v1.YOUR_GRANT_TOKEN",
});

const intent = await client.authorisedExecutionIntents.create({
  action: "github.issue.create",
  target: "github",
  parameters: { title: "Hello from TS SDK", body: "Created through authorised execution." },
});

const result = await intent.execute();

// Result is a discriminated union — the TS compiler enforces mode-aware narrowing.
if (result.mode === "brokered" && result.state === "succeeded") {
  console.log("Issue created:", result.evidence);
  console.log("Receipt verified:", result.receiptVerified);
}
```

Full TypeScript docs in [`ts-sdk/README.md`](ts-sdk/README.md).

## The signed Grant

A Grant is the digital analogue of a physical keycard with a budget and an expiry. The full spec is in [`SPEC.md`](SPEC.md). Each Grant is:

| Property | How it's enforced |
|---|---|
| **Signed** | HMAC-SHA256 over canonical JSON (sorted keys, compact separators — see [`SPEC.md`](SPEC.md) §2.1). Constant-time comparison on verify. |
| **Scoped** | Explicit `allow[]` and `deny[]` action-type lists with glob matching (`payment.*`, `shell.exec`). `deny` wins. Default-deny when `allow` is non-empty. |
| **Bounded** | A currency, a hard `limit`, and a mutable `remaining` spend cap. Atomic decrement under a transaction; refusal at `REQUIRE_APPROVAL` thresholds. |
| **Rate-limited** | `{max, per_seconds}` sliding-window enforcement. |
| **Expiring** | Absolute `expires_at` timestamp. PDP transitions to `expired` on first decision after expiry. |
| **Revocable** | Issuer flips `status=revoked` at any time. Next decision is `DENY`. Revocation is logged with a timestamp. |
| **Attenuable** | Holder can derive a strictly-weaker sub-grant (UCAN-style delegation). The sub-grant can never exceed the parent on any dimension — narrower scope, smaller budget, shorter TTL, stricter approval rules. |
| **Bearer-transportable** | Wire format `v1.<base64url>` for HTTP / MCP transport. The Grant is the *capability*; the real secret stays in the broker. |

### Grant lifecycle states

`active` → `revoked` (issuer kill-switch) / `expired` (TTL elapsed) / `exhausted` (budget hit zero). All transitions are logged and reflected in the next PDP decision.

## The PDP — deterministic decisions

The Policy Decision Point returns one of three decisions for every action:

| Decision | Meaning | What happens next |
|---|---|---|
| `ALLOW` | The Grant is valid, scoped, in-budget, in-rate, not expired, not revoked, and no approval rule fires. | The Kernel mints a PCCB; the broker resolves the credential; the adapter executes; a Receipt is emitted. |
| `DENY` | The Grant is invalid, out-of-scope, out-of-budget, out-of-rate, expired, revoked, or the action is on the deny list. | A Refusal is emitted with a structured reason code. No proof is minted. No credential is resolved. |
| `REQUIRE_APPROVAL` | The action matches an approval rule (e.g. `email.send` always, or `payment.refund > 20`). | The intent is parked in `pending_approval`. An approver with `intent.approve` must approve or deny. Only then does the PDP run again with the approval attached. |

Decisions are **deterministic** — the same Grant + Action + state always produces the same decision. There is no model in the loop; there is no "vibes-based" allow.

## The credential broker — five pluggable providers

The broker is the only component that ever sees the raw credential value. It resolves a credential *reference* (a logical name like `"github_pat"` or `"aws_oidc_role"`) into a materialised `Credential` at call time — the moment a brokered action is about to execute — and drops the reference immediately after the adapter call returns.

| Provider type | When to use | `development_only`? |
|---|---|---|
| **Static environment** | Local dev, CI smoke tests | Yes — broker refuses in production mode |
| **File** | Mounted secrets, sidecar-injected material | Configurable |
| **OIDC** | Short-lived workload-identity tokens (AWS STS, GCP Workload Identity, GitHub OIDC) | No — sets `ttl_seconds`, broker refreshes before expiry |
| **Cloud secret reference** | AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault (broker calls the secrets API; never persists the value) | No |
| **Custom callable** | Your existing credential plumbing — anything that returns a `(value, ttl_seconds)` tuple | No |

The base class sets `__repr__ = "<redacted>"` to prevent accidental disclosure in tracebacks. Providers MUST NOT log, persist, or echo `.value`. Design rules are enforced by tests.

## The GitHub reference adapter

[`src/actenon_permit/adapters/github.py`](src/actenon_permit/adapters/github.py) is the first reference implementation of the `ProviderAdapter` contract. It supports four low-risk, consequential actions:

| Action type | What it does | Reversible? |
|---|---|---|
| `github.issue.create` | Open a new issue on a repository | Yes (close) |
| `github.issue.comment` | Add a comment to an existing issue | Yes (delete) |
| `github.branch.create` | Create a branch from a ref (default: repo default) | Yes (delete) |
| `github.pr.open` | Open a pull request from head → base | Yes (close) |

Design choices that make it a reference:

- **No destructive production actions** — no force-pushes, no repo deletions, no member additions. The adapter exposes only reversible actions.
- **Test mode** — when `test_mode=True`, the adapter does NOT touch the network. It returns deterministic mock responses with realistic shapes. This is what the safe end-to-end demo and the security tests use.
- **Strict parameter validation** — unknown fields are rejected with `InvalidParametersError`. Adapters must not silently ignore unsupported parameters.
- **Redaction** — the GitHub token never appears in any response field. Issue/PR URLs with token query params (defensive code is cheap) are stripped.
- **Idempotency** — GitHub's REST API supports `Idempotency-Key` on a subset of endpoints. Where unsupported, the adapter simulates idempotency in-process by caching `(key, params_hash) → response`. Duplicate keys with different params raise `InvalidParametersError`.
- **Reconciliation** — after `execute()` returns, the broker calls `reconcile()` which (in non-test mode) issues a GET to confirm the resource exists. In test mode, reconcile is a no-op.

## The unified CLI

```bash
actenon demo                          # full safe brokered demo (8 guarantees)
actenon protect quickstart ./my-api   # discover + apply + test in one command
actenon protect deploy --mode observe # staging rollout
actenon protect deploy --mode enforce # production
actenon doctor                        # diagnose configuration
```

`permit serve` hosts the control plane (`/grants`, `/approvals`, `/ledger`) and, with `--with-gateway`, the agent-facing gateway (`/proxy/*`, `/intents/*`) on one localhost port. Control-plane routes require `Authorization: Bearer <admin token>`; the server writes the token to `~/.actenon-permit/admin-token` (0600) and prints only that path (or use `--admin-token-file` / `ACTENON_ADMIN_TOKEN`). Agents only ever hold their grant token, so an agent on the same host cannot issue itself grants, mint tokens, approve its own requests or read other grants. `permit watch` and the TS `ControlPlaneClient({ adminToken })` send the token.

The `actenon` CLI is a thin wrapper over the Permit SDK: every subcommand maps to a function you can also call from the SDK. To scan agent code, use [`actenon-scan`](https://github.com/Actenon/actenon-scan) directly.

## Boundary Kit — resource-boundary protection in 3 commands

The Boundary Kit converts resource-boundary protection from bespoke security code into reviewable configuration. The adoption flow:

```bash
# 1. Discover consequential endpoints + auto-extract parameter mappings
actenon protect quickstart ./my-api

# 2. Deploy in observe mode (safe rollout)
actenon protect deploy --mode observe

# 3. Switch to enforce
actenon protect deploy --mode enforce
```

Parameter types, target mappings, and action names in the manifest are extracted from your FastAPI route signatures; you review the result. On a new API, `quickstart` exits 1 until the manifest has a trusted issuer key (`actenon trust add`) and an audience for each boundary; its report names both gaps.

What the Boundary Kit generates:

- `actenon.boundary.yaml` — a `BoundaryManifest` (per the Protocol) mapping HTTP routes to canonical Actenon actions, with parameter extraction rules, audience, target, and trusted-issuer config.
- `BoundaryMiddleware` — ASGI middleware that intercepts protected routes. Each request must carry the kernel PCCB (`X-Actenon-Proof`) and the exact Action Intent it was minted for (`X-Actenon-Intent`). The middleware requires the intent's action, target and every mapped parameter to equal what the request carries, has the Kernel verify the PCCB against that intent and the boundary's `audience` (signature, time window, action hash), and refuses replays — all before the route handler runs. The trust root is the issuer's Ed25519 public keys under `trusted_issuers[].public_keys` in the manifest (or `pccb_verifier=` in code). **With no trust root, no audience, or no intent, every protected request is refused.** Issuers mint proofs with `actenon_permit.boundary.mint_boundary_proof()` / `proof_headers()`.
- `actenon protect test` — sends real requests through the middleware for each route (valid proof, no proof, altered params/target, replay, wrong audience, expired, malformed, forged-key proofs, alternate route spellings) using a throwaway issuer key, and reports what actually happened plus any trust-configuration gaps.

The Boundary Kit is the **resource-owned mode** implementation. Use it when the resource is the protected endpoint (Placement B in the Kernel README).

## The intent lifecycle — 14 states

Every consequential action enters the system as an `AuthorisedExecutionIntent` and walks through a 14-state lifecycle that prevents both premature execution and post-hoc mutation:

```
            ┌─────────────┐
            │   created   │
            └──────┬──────┘
                   ↓
            ┌─────────────┐
            │  evaluating │  ← PDP runs here
            └──────┬──────┘
                   ↓
        ┌──────────┴──────────┐
        ↓                     ↓
 ┌─────────────┐       ┌─────────────┐
 │   denied    │       │  allowed    │
 └─────────────┘       └──────┬──────┘
                               ↓
                       ┌─────────────────┐
                       │ pending_approval│ ← if REQUIRE_APPROVAL
                       └──────┬──────────┘
                              ↓
                  ┌───────────┴───────────┐
                  ↓                       ↓
           ┌─────────────┐         ┌─────────────┐
           │  approved   │         │  rejected   │
           └──────┬──────┘         └─────────────┘
                  ↓
           ┌─────────────┐
           │  reserving  │  ← budget + replay state reserved atomically
           └──────┬──────┘
                  ↓
           ┌─────────────┐
           │  executing  │  ← PCCB minted, broker resolves cred, adapter runs
           └──────┬──────┘
                  ↓
        ┌─────────┴─────────┐
        ↓                   ↓
 ┌─────────────┐     ┌─────────────┐
 │  succeeded  │     │   failed    │
 └──────┬──────┘     └─────────────┘
        ↓
 ┌─────────────┐
 │  committed  │  ← receipt durable, state final
 └─────────────┘

Plus: refused, cancelled, outcome_unknown
```

States are persisted atomically. The lifecycle is the source of truth — not the broker, not the adapter, not the agent. See [`src/actenon_permit/intent.py`](src/actenon_permit/intent.py).

## Brokered vs resource-owned execution

Permit supports **both** execution modes defined in the Protocol:

| Mode | How Permit is involved | When to use |
|---|---|---|
| `brokered` | Permit mints the PCCB, brokers the credential, runs the adapter, issues the Receipt. | You control the agent framework; you want the agent never to hold the production credential. |
| `resource_owned` | Permit mints the PCCB and hands it to the agent; the **resource** (your FastAPI route, Express endpoint, etc.) verifies it and issues the Receipt. | You cannot fully trust the agent, or the resource is shared by multiple callers, or the resource team is a separate org. |

In `resource_owned` mode, Permit still issues the Grant and mints the PCCB — but the verification step runs at the resource boundary, not in the broker. The Boundary Kit (above) is how you wire the resource side.

## What the agent never does

- **See the raw credential.** The broker resolves it internally and passes it only to the adapter.
- **Bypass proof verification.** The Kernel verifies at the edge; the broker will not resolve the credential until verification passes.
- **Exceed budget / scope / rate.** The PDP enforces at decision time; the lifecycle state machine prevents out-of-order execution.
- **Replay a proof.** Single-use PCCB + lifecycle state machine + durable replay store (atomic claim-once, not check-then-write). Replays are refused (a re-executed intent with `intent:not_executable`; a PCCB presented for another action with `INTENT_MISMATCH`; a reused boundary proof with `REPLAY_DETECTED`).
- **Mutate parameters after approval.** The PCCB binds the action-hash (SHA-256 over `ACTENON-JCS-STRICT-1` canonical JSON of the parameters). Any mutation is refused at the edge by the Kernel (`ACTION_MISMATCH`), and at a Boundary Kit route as `PARAMETER_MISMATCH`.
- **Forward proof to a different tool.** The PCCB binds `audience`. A proof minted for tool A is refused by tool B with `AUDIENCE_MISMATCH`. See the Kernel's [Multi-Agent Execution Model](https://github.com/Actenon/actenon-kernel/blob/main/docs/MULTI_AGENT_EXECUTION_MODEL.md).
- **Silently ignore unsupported parameters.** Adapters reject unknown fields with `InvalidParametersError`.

## Insurer-facing clarity

Every consequential action that runs under Permit produces a cryptographic Receipt that answers the questions a claims adjuster will ask. The full insurer pitch is in [`docs/INSURER_PITCH.md`](docs/INSURER_PITCH.md). The short version:

| Question the adjuster asks | What the Receipt proves |
|---|---|
| Was this exact action authorized before it executed? | The PCCB was issued and signed before the edge released the credential. |
| Was the agent authorized for precisely this amount, target, and purpose? | The PCCB is bound to those exact parameters; any deviation was refused at the edge. |
| Could the logs have been altered after the fact? | No. Receipts are hash-chained into an append-only ledger; any modification is detectable. |
| Was the action replayed or reused? | No. Each proof is single-use with a unique nonce. |
| Was the agent's authority revoked in time? | The revocation is logged with a timestamp; calls after revocation are refused. |

The Kernel's [Insurer Clarity document](docs/INSURER_CLARITY.md) separates three distinct questions — execution integrity, authority-process integrity, and business decision correctness — and is honest about which two cryptography can prove and which one it cannot.

## What's in this repo

| Component | Location |
|---|---|
| Python SDK (sync + async) | [`src/actenon_permit/sdk/`](src/actenon_permit/sdk/) |
| TypeScript SDK (`@actenon/sdk` v1.4.0 on npm) | [`ts-sdk/`](ts-sdk/) — discriminated results, receipt verification, protocol parity |
| Unified CLI | [`src/actenon_permit/unified_cli.py`](src/actenon_permit/unified_cli.py) |
| Boundary Kit (manifest + middleware + auto-discovery) | [`src/actenon_permit/boundary/`](src/actenon_permit/boundary/) |
| Credential providers (5 types) | [`src/actenon_permit/credentials.py`](src/actenon_permit/credentials.py) |
| Provider adapters (GitHub reference) | [`src/actenon_permit/adapters/`](src/actenon_permit/adapters/) |
| Intent lifecycle (14 states) | [`src/actenon_permit/intent.py`](src/actenon_permit/intent.py) |
| Brokered + resource-owned execution | [`src/actenon_permit/execution_modes.py`](src/actenon_permit/execution_modes.py) |
| PDP (decision engine) | [`src/actenon_permit/pdp.py`](src/actenon_permit/pdp.py) |
| Credential broker | [`src/actenon_permit/broker.py`](src/actenon_permit/broker.py) |
| Kernel bridge (PCCB mint + verify) | [`src/actenon_permit/kernel_bridge.py`](src/actenon_permit/kernel_bridge.py) |
| Atomic state store (reserve / commit / release) | [`src/actenon_permit/state.py`](src/actenon_permit/state.py) |
| Ed25519 signer | [`src/actenon_permit/ed25519_signer.py`](src/actenon_permit/ed25519_signer.py) |
| Hash-chained ledger | [`src/actenon_permit/ledger.py`](src/actenon_permit/ledger.py) |
| Grant spec | [`SPEC.md`](SPEC.md) |
| Insurer pitch | [`docs/INSURER_PITCH.md`](docs/INSURER_PITCH.md) |
| Demo policy | [`examples/refund-bot-policy.yaml`](examples/refund-bot-policy.yaml) |

## PyPI / npm

```bash
pip install actenon-permit              # PyPI 1.4.0: Python SDK + `permit` CLI
npm install @actenon/sdk                # TypeScript SDK v1.4.0
```

## Independence

Permit depends on [`actenon-kernel`](https://github.com/Actenon/actenon-kernel) (runtime) and [`actenon-protocol`](https://github.com/Actenon/actenon-protocol) (runtime). It does **not** depend on Cloud or Scan. The SDK, CLI, and Boundary Kit all work without Cloud — `Actenon.local()` gives you the full feature set in-process.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

### Consequential effect ownership

`SQLiteStore` can reserve an `ACTENON-EFFECT-1` identity and its grant budget in
one transaction. Use the trusted `effect_namespace` option on
`PDP.decide_and_mint_pccb` and connect Kernel's `EffectProtector` to
`kernel_bridge.claim_effect_at_edge`. The signed proof is bound to one durable
reservation owner before credentials are released. Uncertain dispatch keeps
the effect and budget held; trusted reconciliation must establish COMMITTED
or NOT_EXECUTED before a repeat can become eligible. See
[the contract, limitations and integrated attack evidence](docs/evidence/effect-ledger/README.md).
