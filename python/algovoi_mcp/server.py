"""
AlgoVoi MCP server — exposes 8 tools via stdio transport to any MCP client
(Claude Desktop, Claude Code, Cursor, Windsurf).

Runtime pipeline (per tool call)::

    raw dict args
       ├─► schemas.py    (Pydantic v2 strict validation)   §4.1
       ├─► tool_*()      (business logic; returns dict)
       ├─► redact.scrub  (strip secrets + truncate strings) §4.2/4.4
       └─► audit.log_call (structured JSON on stderr)       §10

Sections cited above refer to ALGOVOI_MCP.md.
"""

from __future__ import annotations

import base64
import re
import hashlib
import hmac as _hmac
import json
import os
import secrets
import ssl
import sys
import time
from time import monotonic
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import mcp.types as mcp_types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from pydantic import BaseModel, ValidationError

from .audit import log_call
from .client import AlgoVoiClient
from .idempotency import IdempotencyCache
from .networks import CAIP2, NETWORK_INFO, NETWORKS, PROTOCOLS
from .redact import scrub
from .schemas import (
    ComplianceTrustQueryInput,
    ConfirmAuthorityInput,
    CreatePaymentLinkInput,
    CreateRecurringAuthorityInput,
    FetchAgentCardInput,
    GenerateAp2MandateInput,
    GenerateMppChallengeInput,
    GenerateX402ChallengeInput,
    GetAuthorityInput,
    ListAuthoritiesInput,
    ListNetworksInput,
    ManualPullInput,
    PauseAuthorityInput,
    PrepareExtensionPaymentInput,
    ResumeAuthorityInput,
    RevokeAuthorityInput,
    DiscoverResourcesInput,
    GetComplianceAttestationInput,
    SCHEMAS_BY_TOOL,
    ScreenRecipientInput,
    TryMppEndpointInput,
    TryMppSubscriptionInput,
    ListMppSubscriptionsInput,
    CancelMppSubscriptionInput,
    SendA2aMessageInput,
    VerifyAp2PaymentInput,
    VerifyMppReceiptInput,
    VerifyPaymentInput,
    VerifyWebhookInput,
    VerifyX402ProofInput,
)

MAX_WEBHOOK_BODY = 64 * 1024


def _require_payout_address(client: AlgoVoiClient, network: str) -> str:
    """Payout address for a network, or raise when none is set.

    The three challenge/mandate builders (generate_mpp_challenge,
    generate_x402_challenge, generate_ap2_mandate) construct their output
    locally — no Cloud round-trip — and take the receiver from
    payout_address_for(). In Cloud mode the dashboard holds the payout and
    the server cannot read it, so an unconfigured network would otherwise
    emit an empty receiver silently. Fail loudly instead.
    """
    addr = client.payout_address_for(network)
    if not addr:
        env_var = "ALGOVOI_PAYOUT_" + network.replace("_mainnet", "").upper()
        raise ValueError(
            f"No payout address configured for network '{network}'. This tool "
            "builds the challenge locally and cannot read Cloud-managed payouts; "
            f"set {env_var} (or ALGOVOI_PAYOUT_ADDRESS) and restart the server."
        )
    return addr

# ── Response-model toggle (ALGOVOI_MODE env var) ──────────────────────────────
#
# "substrate" (default): tools emit AlgoVoi substrate primitives — action_ref,
#   Ed25519-signed compliance/settlement/refund/cancellation receipts, and the
#   composite trust-query hash + signed CtqResponse.
# "standard": these substrate-only keys are stripped from every tool result,
#   leaving the bare x402 / MPP / AP2 standard response shape. The underlying
#   API still returns them (they are additive/optional); the strip is purely a
#   presentation-layer filter so a caller can A/B the two models live by setting
#   ALGOVOI_MODE on the server.
_SUBSTRATE_FIELDS: frozenset[str] = frozenset({
    "action_ref",
    "compliance_receipt", "compliance_receipt_jws",
    "settlement_attestation", "settlement_attestation_jws",
    "refund_receipt", "refund_receipt_jws",
    "cancellation_receipt", "cancellation_receipt_jws",
    "composite_hash", "ctq_response", "ctq_response_jws",
})


def _strip_substrate(result: dict) -> dict:
    """Remove top-level substrate-only keys for ALGOVOI_MODE=standard."""
    if not isinstance(result, dict):
        return result
    return {k: v for k, v in result.items() if k not in _SUBSTRATE_FIELDS}

# Process-wide idempotency cache — stdio server runs per-client, so this is
# per Claude Desktop / Cursor session.
_IDEMPOTENCY = IdempotencyCache()


# ── Tool implementations (accept validated Pydantic models) ───────────────────

def tool_create_payment_link(client: AlgoVoiClient, args: CreatePaymentLinkInput) -> dict:
    # §6.4 — cached replay for the same idempotency key
    if args.idempotency_key:
        cached = _IDEMPOTENCY.get(args.idempotency_key)
        if cached is not None:
            return cached

    link = client.create_payment_link(
        amount          = args.amount,
        currency        = args.currency,
        label           = args.label,
        network         = args.network,
        redirect_url    = args.redirect_url,
        idempotency_key = args.idempotency_key,
    )
    result = {
        "checkout_url":      link["checkout_url"],
        "token":             client.extract_token(link["checkout_url"]),
        "chain":             link.get("chain", "algorand-mainnet"),
        "amount_microunits": int(link.get("amount_microunits", 0)),
        "amount_display":    f"{args.amount:.2f} {args.currency.upper()}",
    }
    if args.idempotency_key:
        _IDEMPOTENCY.set(args.idempotency_key, result)
    return result


def tool_verify_payment(client: AlgoVoiClient, args: VerifyPaymentInput) -> dict:
    if args.tx_id:
        resp = client.verify_extension_payment(args.token, args.tx_id)
        # /checkout/{token}/verify returns {status: "paid", payment_ledger_id, ...};
        # older/extension shapes used {success: true}. Accept either so a hosted
        # checkout verify is reported correctly (was: only checked "success").
        verified = resp.get("success") is True or resp.get("status") == "paid"
        result: dict = {
            "paid":   verified,
            "status": "verified" if verified else "unverified",
            "error":  resp.get("error") if not verified else None,
        }
        # Surface substrate settlement attestation when present (added 2026-05-28).
        # present only when verified=True and the gateway signing key is provisioned.
        if resp.get("settlement_attestation"):
            result["settlement_attestation"]     = resp["settlement_attestation"]
            result["settlement_attestation_jws"] = resp.get("settlement_attestation_jws")
        return result
    hosted = client.verify_hosted_return(args.token)
    return {"paid": hosted["paid"], "status": hosted["status"]}


def tool_prepare_extension_payment(
    client: AlgoVoiClient, args: PrepareExtensionPaymentInput
) -> dict:
    link = client.create_payment_link(
        amount   = args.amount,
        currency = args.currency,
        label    = args.label,
        network  = args.network,
    )
    info = NETWORK_INFO[args.network]
    return {
        "token":             client.extract_token(link["checkout_url"]),
        "checkout_url":      link["checkout_url"],
        "chain":             link.get("chain", "algorand-mainnet"),
        "amount_microunits": int(link.get("amount_microunits", 0)),
        "asset_id":          info["asset_id"],
        "ticker":            info["asset"],
        "instructions": (
            "Use the returned token with your client-side wallet flow, then call "
            "verify_payment with the tx_id once the on-chain transfer is submitted."
        ),
    }


def tool_verify_webhook(
    webhook_secret_env: Optional[str], args: VerifyWebhookInput
) -> dict:
    # webhook_secret never flows through tool arguments — only env var.
    secret = webhook_secret_env
    if not secret:
        return {
            "valid":   False,
            "payload": None,
            "error":   "webhook_secret not configured (ALGOVOI_WEBHOOK_SECRET env var)",
        }
    body_bytes = args.raw_body.encode("utf-8")
    if len(body_bytes) > MAX_WEBHOOK_BODY:
        return {"valid": False, "payload": None, "error": "body exceeds 64 KiB cap"}

    expected = base64.b64encode(
        _hmac.new(secret.encode(), body_bytes, hashlib.sha256).digest()
    ).decode()
    if not _hmac.compare_digest(expected, args.signature):
        return {"valid": False, "payload": None, "error": "signature mismatch"}
    try:
        return {"valid": True, "payload": json.loads(args.raw_body), "error": None}
    except json.JSONDecodeError:
        return {"valid": False, "payload": None, "error": "body is not valid JSON"}


def tool_list_networks(_: ListNetworksInput) -> dict:
    return {
        "networks":  [{"key": k, **v} for k, v in NETWORK_INFO.items()],
        "protocols": list(PROTOCOLS),
        "note":      "Use `key` as the `network` argument for other AlgoVoi tools.",
    }


def tool_generate_mpp_challenge(
    client: AlgoVoiClient, args: GenerateMppChallengeInput
) -> dict:
    nets       = list(args.networks or ["algorand_mainnet"])
    expires_in = args.expires_in_seconds or 300
    expires_at = time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + expires_in)
    )

    accepts = [
        {
            "scheme":   "algovoi",
            "network":  CAIP2[n],
            "asset":    NETWORK_INFO[n]["asset_id"],
            "receiver": _require_payout_address(client, n),
            "amount":   str(args.amount_microunits),
            "decimals": NETWORK_INFO[n]["decimals"],
        }
        for n in nets
    ]

    request_b64 = base64.b64encode(
        json.dumps({
            "intent":   "charge",
            "resource": args.resource_id,
            "accepts":  accepts,
            "expires":  expires_at,
        }).encode()
    ).decode()

    # Challenge ID: HMAC(random_key, tenant|resource|expires)[:16]
    id_key    = secrets.token_hex(16)
    id_input  = f"{client.tenant_id}|{args.resource_id}|{expires_at}"
    challenge_id = _hmac.new(
        id_key.encode(), id_input.encode(), hashlib.sha256
    ).hexdigest()[:16]

    www_authenticate = (
        f'Payment realm="AlgoVoi", id="{challenge_id}", method="algovoi", '
        f'intent="charge", request="{request_b64}", expires="{expires_at}"'
    )
    x_payment_required = base64.b64encode(
        json.dumps({"accepts": accepts, "expires": expires_at}).encode()
    ).decode()

    return {
        "status_code": 402,
        "headers": {
            "WWW-Authenticate":   www_authenticate,
            "X-Payment-Required": x_payment_required,
        },
        "challenge_id": challenge_id,
        "accepts":      accepts,
        "expires":      expires_at,
        "note": (
            "Return this 402 response from your API. The client must pay on-chain "
            "and re-send with Authorization: Payment <token>."
        ),
    }


def tool_verify_mpp_receipt(
    client: AlgoVoiClient, args: VerifyMppReceiptInput
) -> dict:
    resp = client.verify_mpp_receipt(args.resource_id, args.tx_id, args.network)
    result: dict = {"verified": bool(resp.get("verified") or resp.get("valid"))}
    if resp.get("settlement_attestation"):
        result["settlement_attestation"]     = resp["settlement_attestation"]
        result["settlement_attestation_jws"] = resp.get("settlement_attestation_jws")
    return result


def tool_verify_x402_proof(
    client: AlgoVoiClient, args: VerifyX402ProofInput
) -> dict:
    resp = client.verify_x402_proof(args.proof, args.network)
    return {"verified": bool(resp.get("verified") or resp.get("valid"))}


# ── 9. generate_x402_challenge ────────────────────────────────────────────────

def tool_generate_x402_challenge(
    client: AlgoVoiClient, args: GenerateX402ChallengeInput
) -> dict:
    network    = args.network or "algorand_mainnet"
    net_info   = NETWORK_INFO[network]
    expires_in = args.expires_in_seconds or 300
    expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + expires_in))

    payload = {
        "version":           "1",
        "scheme":            "exact",
        "networkId":         CAIP2[network],
        "maxAmountRequired": str(args.amount_microunits),
        "resource":          args.resource,
        "description":       args.description or "",
        "mimeType":          "application/json",
        "payTo":             _require_payout_address(client, network),
        "maxTimeoutSeconds": expires_in,
        "asset":             net_info["asset_id"],
        "decimals":          net_info["decimals"],
        "extra":             {},
    }
    x_payment_required = base64.b64encode(json.dumps(payload).encode()).decode()

    return {
        "status_code": 402,
        "headers": {
            "X-Payment-Required": x_payment_required,
        },
        "payload": payload,
        "expires": expires_at,
        "note": (
            "Return this 402 response from your API. The client must pay on-chain "
            "and re-send with X-Payment: <base64-proof>, then verify with verify_x402_proof."
        ),
    }


# ── 10. generate_ap2_mandate ──────────────────────────────────────────────────

def tool_generate_ap2_mandate(
    client: AlgoVoiClient, args: GenerateAp2MandateInput
) -> dict:
    network    = args.network or "algorand_mainnet"
    net_info   = NETWORK_INFO[network]
    expires_in = args.expires_in_seconds or 300
    expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + expires_in))

    id_key     = secrets.token_hex(16)
    id_input   = f"{client.tenant_id}|{args.resource_id}|{expires_at}"
    mandate_id = _hmac.new(
        id_key.encode(), id_input.encode(), hashlib.sha256
    ).hexdigest()[:16]

    mandate = {
        "version":    "0.1",
        "type":       "PaymentMandate",
        "mandate_id": mandate_id,
        "payee": {
            "address":  _require_payout_address(client, network),
            "network":  CAIP2[network],
            "asset_id": net_info["asset_id"],
        },
        "amount": {
            "value":    str(args.amount_microunits),
            "decimals": net_info["decimals"],
        },
        "resource":    args.resource_id,
        "description": args.description or "",
        "expires":     expires_at,
        "protocol":    "algovoi-ap2/0.1",
    }
    mandate_b64 = base64.b64encode(json.dumps(mandate).encode()).decode()

    return {
        "mandate_id":  mandate_id,
        "mandate":     mandate,
        "mandate_b64": mandate_b64,
        "expires":     expires_at,
        "note": (
            "Include mandate_b64 in the AP2-Payment-Required header. "
            "The paying agent submits on-chain, then call verify_ap2_payment "
            "with the mandate_id and tx_id."
        ),
    }


# ── 11. verify_ap2_payment ────────────────────────────────────────────────────

def tool_verify_ap2_payment(
    client: AlgoVoiClient, args: VerifyAp2PaymentInput
) -> dict:
    resp = client.verify_ap2_payment(args.mandate_id, args.tx_id, args.network)
    result: dict = {"verified": bool(resp.get("verified") or resp.get("valid"))}
    if resp.get("settlement_attestation"):
        result["settlement_attestation"]     = resp["settlement_attestation"]
        result["settlement_attestation_jws"] = resp.get("settlement_attestation_jws")
    return result


# ── 12. fetch_agent_card ─────────────────────────────────────────────────────

def tool_fetch_agent_card(args: FetchAgentCardInput) -> dict:
    url = args.agent_url.rstrip("/") + "/.well-known/agent.json"
    try:
        req = Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "algovoi-mcp/1.2.0"},
        )
        with urlopen(req, timeout=5) as resp:
            body = resp.read(64 * 1024)
        card = json.loads(body)
        return {"agent_url": args.agent_url, "card": card, "error": None}
    except Exception as exc:
        return {"agent_url": args.agent_url, "card": None, "error": str(exc)}


# ── 13. send_a2a_message ──────────────────────────────────────────────────────

def tool_send_a2a_message(args: SendA2aMessageInput) -> dict:
    url        = args.agent_url.rstrip("/") + "/message:send"
    message_id = args.message_id or secrets.token_hex(16)
    payload    = json.dumps({
        "message": {
            "role":      "user",
            "parts":     [{"type": "text", "text": args.text}],
            "messageId": message_id,
        },
    }).encode()
    headers = {
        "Content-Type": "application/json",
        "Accept":       "application/json",
        "User-Agent":   "algovoi-mcp/1.2.0",
    }
    if args.payment_proof:
        headers["Authorization"] = f"Payment {args.payment_proof}"

    try:
        req = Request(url, data=payload, headers=headers, method="POST")
        with urlopen(req, timeout=30) as resp:
            body = resp.read(256 * 1024)
        task = json.loads(body)
        return {"payment_required": False, "agent_url": args.agent_url, "task": task}
    except HTTPError as exc:
        if exc.code == 402:
            challenge_headers = dict(exc.headers)
            body402: dict = {}
            try:
                body402 = json.loads(exc.read(64 * 1024))
            except Exception:
                pass
            return {
                "payment_required":  True,
                "challenge_headers": challenge_headers,
                "request_id":        body402.get("request_id"),
                "agent_url":         args.agent_url,
                "note": (
                    "Pay on-chain then retry with payment_proof set. "
                    "Inspect challenge_headers — WWW-Authenticate = MPP, "
                    "X-Payment-Required = x402, X-AP2-Cart-Mandate = AP2."
                ),
            }
        return {
            "payment_required": False,
            "agent_url":        args.agent_url,
            "task":             None,
            "error":            f"HTTP {exc.code}: {exc.reason}",
        }
    except Exception as exc:
        return {
            "payment_required": False,
            "agent_url":        args.agent_url,
            "task":             None,
            "error":            str(exc),
        }


# ── 14-21. Tier 2 — Standing-Authority Recurring Payments ────────────────────
#
# Eight tools exposing the full subscription lifecycle. Mirrors the
# TypeScript MCP tier 2 surface. Each function takes a validated
# Pydantic model and returns a dict shaped for the MCP wire.

def tool_create_recurring_authority(
    client: AlgoVoiClient, args: CreateRecurringAuthorityInput,
) -> dict:
    resp = client.create_recurring_authority(
        subscription_id         = args.subscription_id,
        chain                   = args.chain,
        customer_wallet_address = args.customer_wallet_address,
        cap_amount_minor        = args.cap_amount_minor,
        cap_period_seconds      = args.cap_period_seconds,
        per_cycle_amount_minor  = args.per_cycle_amount_minor,
        asset                   = args.asset,
        metadata                = args.metadata,
    )
    authority = resp.get("authority", {})
    return {
        "authority_id":            authority.get("id"),
        "status":                  authority.get("status"),
        "chain":                   authority.get("chain"),
        "cap_amount_minor":        authority.get("cap_amount_minor"),
        "customer_signing_payload": resp.get("customer_signing_payload"),
        "authorisation_url":       resp.get("authorisation_url"),
        "next_step": (
            "Pass customer_signing_payload to the customer's wallet "
            "(Pera/Defly/MetaMask/Phantom/HashPack/Freighter) for signing. "
            "After the on-chain transaction lands, call confirm_authority"
            "(authority_id, on_chain_address)."
        ),
    }


def tool_get_authority(client: AlgoVoiClient, args: GetAuthorityInput) -> dict:
    return client.get_authority(args.authority_id)


def tool_list_authorities(
    client: AlgoVoiClient, args: ListAuthoritiesInput,
) -> dict:
    auths = client.list_authorities(
        subscription_id = args.subscription_id,
        status          = args.status,
        limit           = args.limit if args.limit is not None else 50,
        offset          = args.offset if args.offset is not None else 0,
    )
    return {"authorities": auths, "count": len(auths)}


def tool_confirm_authority(
    client: AlgoVoiClient, args: ConfirmAuthorityInput,
) -> dict:
    return client.confirm_authority(
        args.authority_id,
        on_chain_address   = args.on_chain_address,
        first_cycle_due_at = args.first_cycle_due_at,
    )


def tool_revoke_authority(
    client: AlgoVoiClient, args: RevokeAuthorityInput,
) -> dict:
    return client.revoke_authority(args.authority_id)


def tool_pause_authority(
    client: AlgoVoiClient, args: PauseAuthorityInput,
) -> dict:
    return client.pause_authority(args.authority_id)


def tool_resume_authority(
    client: AlgoVoiClient, args: ResumeAuthorityInput,
) -> dict:
    return client.resume_authority(
        args.authority_id,
        next_cycle_due_at = args.next_cycle_due_at,
    )


def tool_manual_pull(
    client: AlgoVoiClient, args: ManualPullInput,
) -> dict:
    return client.manual_pull(
        authority_id    = args.authority_id,
        amount_minor    = args.amount_minor,
        idempotency_key = args.idempotency_key,
    )


def _parse_mpp_www_auth(header: str) -> dict:
    """Decode a WWW-Authenticate: Payment header into structured challenge data."""
    result: dict = {"raw_header": header}
    if not header.lower().startswith("payment"):
        return result
    token_m    = re.search(r'token="([^"]+)"',    header)
    resource_m = re.search(r'resource="([^"]+)"', header)
    if resource_m:
        result["resource_id"] = resource_m.group(1)
    if token_m:
        try:
            raw = token_m.group(1)
            padded = raw + "=" * (-len(raw) % 4)
            decoded = json.loads(base64.b64decode(padded).decode("utf-8"))
            result["challenge"] = decoded
            if "accepts" in decoded:
                result["accepts"] = decoded["accepts"]
            if "expires" in decoded:
                result["expires"] = decoded["expires"]
        except Exception:
            result["token_raw"] = token_m.group(1)
    return result


def tool_try_mpp_endpoint(_client: AlgoVoiClient, args: TryMppEndpointInput) -> dict:
    """Probe any MPP-enabled URL. On 402 parse and return the payment challenge."""
    method = (args.method or "GET").upper()
    req = Request(args.url, method=method)
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", AlgoVoiClient._UA)
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=30, context=ctx) as resp:
            body = resp.read().decode("utf-8", errors="replace")[:2048]
            return {
                "status":           resp.status,
                "payment_required": False,
                "message":          "Resource is accessible without payment.",
                "body_preview":     body,
            }
    except HTTPError as exc:
        if exc.code != 402:
            return {"status": exc.code, "payment_required": False, "error": str(exc)}
        www_auth = exc.headers.get("WWW-Authenticate", "")
        return {"status": 402, "payment_required": True, **_parse_mpp_www_auth(www_auth)}
    except URLError as exc:
        return {"error": "unreachable", "detail": str(exc.reason)}


def tool_discover_resources(client: AlgoVoiClient, _args: DiscoverResourcesInput) -> dict:
    """Fetch the public AlgoVoi Bazaar catalog — all x402/MPP payable resources."""
    url = f"{client.api_base}/discovery/resources"
    req = Request(url, headers={"Accept": "application/json", "User-Agent": AlgoVoiClient._UA}, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=30, context=ctx) as resp:
            return json.loads(resp.read())
    except (HTTPError, URLError) as exc:
        return {"error": "discovery_unavailable", "detail": str(exc)}


def tool_screen_recipient(client: AlgoVoiClient, args: ScreenRecipientInput) -> dict:
    """Pre-payment SAMLA s.20 / OFSI / OFAC sanctions + KYB screen."""
    payload: dict = {
        "recipient_address": args.recipient_address,
        "network":           args.network,
    }
    if args.amount_microunits is not None:
        payload["amount_microunits"] = args.amount_microunits
    if args.asset is not None:
        payload["asset"] = args.asset
    body = json.dumps(payload).encode()
    url = f"{client.api_base}/compliance/screen"
    req = Request(
        url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": AlgoVoiClient._UA},
        method="POST",
    )
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=30, context=ctx) as resp:
            return json.loads(resp.read())
    except HTTPError as exc:
        body_err = exc.read().decode("utf-8", errors="replace")[:200]
        return {"error": "screen_failed", "status": exc.code, "detail": body_err}
    except URLError as exc:
        return {"error": "screen_unavailable", "detail": str(exc.reason)}


def tool_get_compliance_attestation(
    client: AlgoVoiClient, _args: GetComplianceAttestationInput
) -> dict:
    """Fetch the operator's public compliance posture (frameworks, sanctions sources, KYB, audit chain)."""
    url = f"{client.api_base}/compliance/attestation"
    req = Request(url, headers={"Accept": "application/json", "User-Agent": AlgoVoiClient._UA}, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=30, context=ctx) as resp:
            return json.loads(resp.read())
    except (HTTPError, URLError) as exc:
        return {"error": "attestation_unavailable", "detail": str(exc)}


def tool_compliance_trust_query(
    client: AlgoVoiClient, args: ComplianceTrustQueryInput
) -> dict:
    """Composite trust verdict over a chain of substrate receipts.

    Submit decoded compliance receipts, settlement attestations, refund receipts,
    and/or cancellation receipts. Returns TRUSTED/PROVISIONAL/INSUFFICIENT_EVIDENCE/
    UNTRUSTED plus a content-addressed composite_hash (deterministic, order-invariant)
    and a signed CtqResponse with Ed25519 JWS.

    Pass receipts from screen_recipient (compliance_receipt field) and verify_payment
    (settlement_attestation field) to get a composite trust verdict covering the
    full pre-payment + post-settlement lifecycle.
    """
    url = f"{client.api_base}/compliance/trust-query"
    body = json.dumps({"receipts": args.receipts}).encode()
    req = Request(
        url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": AlgoVoiClient._UA},
        method="POST",
    )
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=30, context=ctx) as resp:
            return json.loads(resp.read())
    except HTTPError as exc:
        body_err = exc.read().decode("utf-8", errors="replace")[:300]
        return {"error": "trust_query_failed", "status": exc.code, "detail": body_err}
    except URLError as exc:
        return {"error": "trust_query_unavailable", "detail": str(exc.reason)}


# ── MPP subscription tools (v1.3.0 — tempoxyz/mpp-specs#230 surface) ────────
#
# Three tools exposing the MPP subscription lifecycle. The probe tool is
# unauth (public hosted-checkout surface); the list + cancel tools use the
# admin API endpoints on /internal/tenants/{tenant_id}/mpp-subscriptions
# and require an API key with admin scope on that tenant.


def _parse_mpp_subscription_402(body_bytes: bytes) -> dict:
    """Decode the gateway's 402 body for an MPP subscription endpoint.

    The gateway returns a dual envelope from /mpp/sub/{tenant_short_id}/{rid}:
    either RFC 9457 problem+json (`type`/`title`/`accepts` at top level) or
    canonical x402 v2 strict. Both shapes carry the same accepts[] array
    where each leg has `network`, `amount`, `asset`, `payTo`, plus
    `extra.periodCount`, `extra.periodUnit`, `extra.intent='subscription'`
    for subscription resources.
    """
    try:
        body = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        return {"raw_body_preview": body_bytes.decode("utf-8", errors="replace")[:512]}

    accepts = body.get("accepts")
    if not isinstance(accepts, list):
        # Some shapes nest under payment.accepts (older MPP dual envelope)
        payment = body.get("payment") or {}
        accepts = payment.get("accepts") if isinstance(payment, dict) else None

    legs: list[dict] = []
    for a in (accepts or []):
        if not isinstance(a, dict):
            continue
        extra = a.get("extra") or {}
        legs.append({
            "network":      a.get("network"),
            "amount":       a.get("amount") or a.get("maxAmountRequired"),
            "asset":        a.get("asset"),
            "payTo":        a.get("payTo") or a.get("payto"),
            "scheme":       a.get("scheme"),
            "resource":     a.get("resource"),
            # Subscription-specific extras — None on one-shot challenges.
            "period_count": extra.get("periodCount"),
            "period_unit":  extra.get("periodUnit"),
            "intent":       extra.get("intent") or a.get("intent"),
            "asset_name":   extra.get("name"),
            "decimals":     extra.get("decimals"),
            "description":  extra.get("description"),
        })

    is_subscription = any(
        (l.get("intent") == "subscription") or
        (l.get("period_count") is not None and l.get("period_unit") is not None)
        for l in legs
    )

    challenges = body.get("challenges") or []

    return {
        "envelope_type":  body.get("type"),
        "is_subscription": is_subscription,
        "accepts":        legs,
        "challenge_ids":  [c.get("id") for c in challenges if isinstance(c, dict)],
        "expires":        body.get("expires") or (challenges[0].get("expires") if challenges else None),
    }


def tool_try_mpp_subscription(_client: AlgoVoiClient, args: TryMppSubscriptionInput) -> dict:
    """Probe a public MPP subscription URL and parse the 402 envelope.

    Surfaces subscription-specific extras (periodCount, periodUnit, intent)
    so the agent can present the subscription terms to the user before
    submitting an authority credential.
    """
    req = Request(args.url, method="GET")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", AlgoVoiClient._UA)
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=30, context=ctx) as resp:
            body = resp.read()[:8192]
            return {
                "url":              args.url,
                "status":           resp.status,
                "payment_required": False,
                "message":          "Resource is accessible without payment.",
                "body_preview":     body.decode("utf-8", errors="replace")[:512],
            }
    except HTTPError as exc:
        if exc.code != 402:
            return {"url": args.url, "status": exc.code, "payment_required": False, "error": str(exc)}
        parsed = _parse_mpp_subscription_402(exc.read()[:8192])
        # Some legacy paths only carry the challenge in the WWW-Authenticate header.
        www_auth = exc.headers.get("WWW-Authenticate", "")
        if not parsed.get("accepts") and www_auth:
            parsed.update(_parse_mpp_www_auth(www_auth))
        return {
            "url":              args.url,
            "status":           402,
            "payment_required": True,
            **parsed,
        }
    except URLError as exc:
        return {"url": args.url, "error": "unreachable", "detail": str(exc.reason)}


def tool_list_mpp_subscriptions(client: AlgoVoiClient, args: ListMppSubscriptionsInput) -> dict:
    """List MPP subscriptions for the tenant.

    Calls `GET /internal/tenants/{tenant_id}/mpp-subscriptions` via the
    authenticated client. Optional status filter and pagination limit.
    """
    path = f"/internal/tenants/{args.tenant_id}/mpp-subscriptions"
    params: list[str] = []
    if args.status:
        params.append(f"status={args.status}")
    if args.limit is not None:
        params.append(f"limit={args.limit}")
    if params:
        path = f"{path}?{'&'.join(params)}"
    try:
        resp = client._get(path)
    except HTTPError as exc:
        return {"error": "list_failed", "status": exc.code, "detail": exc.read().decode("utf-8", errors="replace")[:300]}
    except URLError as exc:
        return {"error": "unreachable", "detail": str(exc.reason)}
    subs = resp.get("subscriptions") if isinstance(resp, dict) else resp
    if not isinstance(subs, list):
        return resp if isinstance(resp, dict) else {"subscriptions": []}
    return {"subscriptions": subs, "count": len(subs)}


def tool_cancel_mpp_subscription(
    client: AlgoVoiClient, args: CancelMppSubscriptionInput,
) -> dict:
    """Cancel an active MPP subscription.

    The next due renewal pull will not execute; the current period is
    already paid and unaffected. Returns the cancellation receipt.
    """
    path = f"/internal/tenants/{args.tenant_id}/mpp-subscriptions/{args.subscription_id}/cancel"
    try:
        return client._post(path, {})
    except HTTPError as exc:
        return {
            "error":  "cancel_failed",
            "status": exc.code,
            "detail": exc.read().decode("utf-8", errors="replace")[:300],
        }
    except URLError as exc:
        return {"error": "unreachable", "detail": str(exc.reason)}


# ── Tool schemas (MCP wire format — JSON Schema) ──────────────────────────────

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "create_payment_link",
        "description": (
            "Create a hosted AlgoVoi checkout URL for a given amount and chain. "
            "Returns a short token and public URL the customer can visit to pay in USDC "
            "or native tokens (Algorand / VOI / Hedera / Stellar)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount":          {"type": "number",  "description": "Payment amount in fiat units (e.g. 5.00 for $5.00)."},
                "currency":        {"type": "string",  "description": "ISO currency code — e.g. USD, GBP, EUR."},
                "label":           {"type": "string",  "description": 'Short order label (e.g. "Order #123").'},
                "network":         {"type": "string",  "enum": list(NETWORKS), "description": "Preferred blockchain network."},
                "redirect_url":    {"type": "string", "description": "https URL to return the customer to after payment (optional)."},
                "idempotency_key": {"type": "string", "description": "16–64 char token — duplicate calls within 24h return the same checkout URL."},
            },
            "required":             ["amount", "currency", "label", "network"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_payment",
        "description": (
            "Verify that a payment for a given checkout token has settled. Returns paid/unpaid "
            "status. If tx_id is supplied, verifies that specific on-chain transaction; "
            "otherwise uses hosted-checkout status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "Short token returned by create_payment_link."},
                "tx_id": {"type": "string", "description": "Optional on-chain transaction ID to verify against the token."},
            },
            "required":             ["token"],
            "additionalProperties": False,
        },
    },
    {
        "name": "prepare_extension_payment",
        "description": (
            "Prepare an in-page wallet-extension payment (Algorand / VOI only). Returns the token "
            "and chain parameters a frontend can use to ask a browser wallet to sign and submit "
            "the transfer, then verify with verify_payment + tx_id."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount":   {"type": "number"},
                "currency": {"type": "string"},
                "label":    {"type": "string"},
                "network":  {"type": "string", "enum": ["algorand_mainnet", "voi_mainnet", "algorand_mainnet_algo", "voi_mainnet_voi", "algorand_testnet", "voi_testnet", "algorand_testnet_algo", "voi_testnet_voi"]},
            },
            "required":             ["amount", "currency", "label", "network"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_webhook",
        "description": (
            "Verify an AlgoVoi webhook HMAC-SHA256 signature. Returns {valid: true, payload: "
            "<parsed-json>} if the signature matches the server's configured webhook secret "
            "(ALGOVOI_WEBHOOK_SECRET env var — never passed as a tool argument)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_body":  {"type": "string", "description": "Raw webhook POST body as a UTF-8 string."},
                "signature": {"type": "string", "description": "Base64 signature from the X-AlgoVoi-Signature header."},
            },
            "required":             ["raw_body", "signature"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_networks",
        "description": (
            "List the blockchain networks AlgoVoi supports, with asset IDs, decimals, and "
            "CAIP-2 identifiers. Offline tool — no API call."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "generate_mpp_challenge",
        "description": (
            "Generate an IETF MPP (draft-ryan-httpauth-payment) 402 challenge that an API server "
            "can return to gate a resource. Produces the WWW-Authenticate and X-Payment-Required "
            "headers plus the challenge_id to echo."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id":       {"type": "string",  "description": 'Logical resource identifier (e.g. "premium-kb").'},
                "amount_microunits": {"type": "integer", "description": "Amount in asset micro-units (1 USDC = 1_000_000)."},
                "networks": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(NETWORKS)},
                    "description": 'Networks to accept. Defaults to ["algorand_mainnet"] if omitted.',
                },
                "expires_in_seconds": {"type": "integer", "description": "Challenge TTL; default 300."},
            },
            "required":             ["resource_id", "amount_microunits"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_mpp_receipt",
        "description": (
            "Verify an MPP receipt (on-chain transaction ID) for a given resource — returns "
            "{verified: true} if the transaction paid the resource's declared amount to the "
            "tenant's payout address."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id": {"type": "string"},
                "tx_id":       {"type": "string"},
                "network":     {"type": "string", "enum": list(NETWORKS)},
            },
            "required":             ["resource_id", "tx_id", "network"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_x402_proof",
        "description": (
            "Verify an x402 on-chain payment for a resource — returns {verified: true} if the "
            "transaction paid the correct amount to the tenant's payout address on the given network."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "proof":   {"type": "string", "description": "Base64 payment payload from X-Payment header."},
                "network": {"type": "string", "enum": list(NETWORKS)},
            },
            "required":             ["proof", "network"],
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_x402_challenge",
        "description": (
            "Generate an x402 (spec v1) 402 Payment Required response for gating a resource. "
            "Returns the X-Payment-Required header value and full payload. The client must pay "
            "on-chain and re-send with X-Payment: <base64-proof>, then verify with verify_x402_proof."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource":          {"type": "string",  "description": "Resource URL or identifier being gated."},
                "amount_microunits": {"type": "integer", "description": "Amount in asset micro-units (1 USDC = 1_000_000)."},
                "network":           {"type": "string",  "enum": list(NETWORKS), "description": "Network to accept. Defaults to algorand_mainnet."},
                "expires_in_seconds": {"type": "integer", "description": "Challenge TTL in seconds; default 300."},
                "description":       {"type": "string",  "description": "Optional human-readable description shown in the payment prompt."},
            },
            "required":             ["resource", "amount_microunits"],
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_ap2_mandate",
        "description": (
            "Generate an AP2 v0.1 PaymentMandate for agent-to-agent payment. Returns the mandate "
            "object and its base64 encoding for the AP2-Payment-Required header. After the paying "
            "agent submits on-chain, call verify_ap2_payment to confirm."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id":       {"type": "string",  "description": "Logical resource or task identifier."},
                "amount_microunits": {"type": "integer", "description": "Amount in asset micro-units (1 USDC = 1_000_000)."},
                "network":           {"type": "string",  "enum": list(NETWORKS), "description": "Network to accept. Defaults to algorand_mainnet."},
                "expires_in_seconds": {"type": "integer", "description": "Mandate TTL in seconds; default 300."},
                "description":       {"type": "string",  "description": "Optional description of the resource or task."},
            },
            "required":             ["resource_id", "amount_microunits"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_ap2_payment",
        "description": (
            "Confirm an AP2 on-chain payment — returns {verified: true} if the transaction "
            "satisfies the mandate's amount and recipient. Call after the paying agent submits on-chain."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mandate_id": {"type": "string", "description": "mandate_id returned by generate_ap2_mandate."},
                "tx_id":      {"type": "string", "description": "On-chain transaction ID submitted by the paying agent."},
                "network":    {"type": "string", "enum": list(NETWORKS)},
            },
            "required":             ["mandate_id", "tx_id", "network"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fetch_agent_card",
        "description": (
            "Fetch an A2A agent's public discovery card from {agent_url}/.well-known/agent.json. "
            "Returns the agent's name, capabilities, skills, and supported payment schemes. "
            "Use this before send_a2a_message to understand what the agent does and what it costs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_url": {
                    "type":        "string",
                    "description": "Base HTTPS URL of the A2A agent (e.g. https://api1.example.com). Must start with https://.",
                },
            },
            "required":             ["agent_url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "send_a2a_message",
        "description": (
            "Send a message to a payment-gated A2A v1.0 agent (POST {agent_url}/message:send). "
            "First call with no payment_proof — if the agent requires payment it returns "
            "payment_required=true with challenge_headers (MPP / x402 / AP2). "
            "Inspect the challenge, pay on-chain using the matching generate_*_challenge tool, "
            "then retry with the payment_proof. On success returns the task result."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_url": {
                    "type":        "string",
                    "description": "Base HTTPS URL of the A2A agent. Must start with https://.",
                },
                "text": {
                    "type":        "string",
                    "description": "Message text to send (max 4096 chars).",
                },
                "payment_proof": {
                    "type":        "string",
                    "description": (
                        "Optional payment proof to include as Authorization: Payment <proof>. "
                        "Obtain after paying on-chain following a 402 challenge."
                    ),
                },
                "message_id": {
                    "type":        "string",
                    "description": "Optional idempotency ID for the message (max 64 chars). Auto-generated if omitted.",
                },
            },
            "required":             ["agent_url", "text"],
            "additionalProperties": False,
        },
    },
    # ── Tier 2 — Standing-Authority Recurring Payments ────────────────────
    {
        "name": "create_recurring_authority",
        "description": (
            "Create a Tier 2 standing authority for an existing AlgoVoi subscription. "
            "Tier 2 = 'customer signs ONCE, AlgoVoi auto-pulls per cycle' — the "
            "subscription / agent-bound spending pattern (vs Tier 1's pay-on-every-invoice). "
            "Returns {authority_id, status, customer_signing_payload, next_step}. "
            "The customer_signing_payload is a chain-specific template (Algorand "
            "SpendingCapVault 6-action group, EVM ERC-20 approve, Solana SPL Approve, "
            "Hedera HTS allowance, or Stellar Soroban auth_entry) — hand it to the "
            "customer's wallet (Pera/Defly/MetaMask/Phantom/HashPack/Freighter) for signing. "
            "After the on-chain transaction lands, call confirm_authority to mark the "
            "authority active. AlgoVoi's cycle reaper then auto-pulls per cap_period_seconds. "
            "Stellar uses 7-decimal precision for USDC; every other chain uses 6 — pass "
            "cap_amount_minor in chain-native atomic units. "
            "Authentication: requires ALGOVOI_API_KEY and ALGOVOI_TENANT_ID env vars. "
            "Errors: throws if chain is unsupported, period < 86400, or per_cycle_amount_minor > cap_amount_minor."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "subscription_id": {
                    "type":        "string",
                    "description": "UUID of the Tier 1 subscription this authority is bound to. Create one via the dashboard or POST /v1/subscriptions first.",
                },
                "chain": {
                    "type":        "string",
                    "enum": [
                        "algorand_mainnet", "algorand_testnet",
                        "voi_mainnet",      "voi_testnet",
                        "base_mainnet",     "base_sepolia",
                        "tempo_mainnet",    "tempo_testnet",
                        "solana_mainnet",   "solana_devnet",
                        "hedera_mainnet",   "hedera_testnet",
                        "stellar_mainnet",  "stellar_testnet",
                    ],
                    "description": "Blockchain network to authorise on. Each chain uses its native primitive.",
                },
                "customer_wallet_address": {
                    "type":        "string",
                    "description": "Customer's chain-native address (Algorand 58-char base32, EVM 0x-prefixed hex, Solana base58, Hedera 0.0.X, Stellar G-address).",
                },
                "cap_amount_minor": {
                    "type":        "integer",
                    "description": "Total spend cap over cap_period_seconds, in chain-native atomic units. e.g. 12 × $10 USDC on Algorand: 120_000_000 (6 decimals). Stellar: 1_200_000_000 (7 decimals).",
                },
                "cap_period_seconds": {
                    "type":        "integer",
                    "description": "Cap window length in seconds. Must be >= 86400 (1 day). Typical: 365 * 86400 = 31_536_000 for annual.",
                },
                "per_cycle_amount_minor": {
                    "type":        "integer",
                    "description": "Per-pull cap, in atomic units. Each cycle pulls at most this much. Must be <= cap_amount_minor.",
                },
                "asset": {
                    "type":        "string",
                    "description": "Asset symbol — defaults to USDC. Native coins (VOI/HBAR/XLM/ETH/SOL) supported per chain.",
                },
                "metadata": {
                    "type":        "object",
                    "description": "Free-form tenant metadata, forwarded on every webhook event.",
                    "additionalProperties": True,
                },
            },
            "required":             ["subscription_id", "chain", "customer_wallet_address", "cap_amount_minor", "cap_period_seconds", "per_cycle_amount_minor"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_authority",
        "description": (
            "Fetch the current state of a Tier 2 recurring authority by id. "
            "Returns {id, status, on_chain_address, cap_remaining_minor, cycles_pulled, "
            "cycles_failed, last_error, ...}. status transitions: pending → active (after "
            "confirm_authority) → revoking → revoked, or paused/resumed mid-life, or "
            "expired when the cap_amount or auth lifetime is exhausted."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "authority_id": {"type": "string", "description": "UUID returned by create_recurring_authority."},
            },
            "required":             ["authority_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_authorities",
        "description": (
            "List Tier 2 recurring authorities for this tenant. Returns {authorities: [...], count}. "
            "Optionally filter by subscription_id or status (pending/active/paused/revoking/revoked/expired). "
            "Default limit 50, max 200."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "subscription_id": {"type": "string",  "description": "Filter to authorities for one subscription."},
                "status":          {"type": "string",  "description": "Filter by status: pending / active / paused / revoking / revoked / expired."},
                "limit":           {"type": "integer", "description": "Max results (1-200, default 50)."},
                "offset":          {"type": "integer", "description": "Pagination offset (default 0)."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "confirm_authority",
        "description": (
            "Mark a pending Tier 2 authority active after on-chain landing. Most flows "
            "use AlgoVoi's hosted widget which calls this automatically via webhook — "
            "surfaced here for self-hosted wallet UIs. on_chain_address format depends on "
            "the chain: Algorand/VOI 'app:<application_id>', EVM '0x<tx_hash>', Solana "
            "'<base58 tx signature>', Hedera '<account_id>@<seconds>.<nanos>', Stellar "
            "'<64-char hex tx hash>'."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "authority_id":      {"type": "string", "description": "UUID returned by create_recurring_authority."},
                "on_chain_address":  {"type": "string", "description": "Chain-native handle of the landed authorisation transaction."},
                "first_cycle_due_at": {"type": "string", "description": "Optional ISO8601 first-cycle due-at; gateway computes one if omitted."},
            },
            "required":             ["authority_id", "on_chain_address"],
            "additionalProperties": False,
        },
    },
    {
        "name": "revoke_authority",
        "description": (
            "Revoke an active Tier 2 authority. Gateway constructs the chain-specific "
            "revocation transaction (Algorand vault owner_withdraw + remove_agent, EVM "
            "approve(0), Solana SPL revoke, Hedera approve(amount=0), Stellar Soroban "
            "auth-entry expiry); the customer's wallet signs it. Authority transitions to "
            "'revoking' until on-chain landing, then 'revoked'."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "authority_id": {"type": "string", "description": "UUID of the authority to revoke."},
            },
            "required":             ["authority_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pause_authority",
        "description": (
            "Pause an active Tier 2 authority — no on-chain action. Stops cycle pulls until "
            "resume_authority is called. Useful for billing holds, manual review, or "
            "customer-initiated 'pause my subscription' flows."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "authority_id": {"type": "string", "description": "UUID of the authority to pause."},
            },
            "required":             ["authority_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "resume_authority",
        "description": (
            "Resume a paused Tier 2 authority. Optionally specify next_cycle_due_at "
            "(ISO8601) to delay the first post-resume pull; otherwise pulls resume "
            "immediately on the existing schedule."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "authority_id":      {"type": "string", "description": "UUID of the authority to resume."},
                "next_cycle_due_at": {"type": "string", "description": "Optional ISO8601 timestamp for the next cycle pull."},
            },
            "required":             ["authority_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "manual_pull",
        "description": (
            "Manually trigger a one-off Tier 2 pull (catch-up after dunning, prorated "
            "mid-cycle billing). Most pulls fire automatically via the cycle reaper — "
            "only use this for proration or catch-up flows. amount_minor must be <= "
            "the authority's per_cycle_amount_minor."
        ),
        "inputSchema": {
            "type":       "object",
            "properties": {
                "authority_id":    {"type": "string",  "description": "UUID of an active authority."},
                "amount_minor":    {"type": "integer", "description": "Pull amount in atomic units. Must be <= per_cycle_amount_minor."},
                "idempotency_key": {"type": "string",  "description": "Optional client-supplied key for retry safety (max 128 chars)."},
            },
            "required":             ["authority_id", "amount_minor"],
            "additionalProperties": False,
        },
    },
    # ── Discovery & Compliance ────────────────────────────────────────────────
    {
        "name": "try_mpp_endpoint",
        "description": (
            "Probe any MPP-enabled URL to discover its payment requirements without paying. "
            "Sends a GET (or specified method) request; if the server responds 402, parses the "
            "WWW-Authenticate: Payment challenge and returns the decoded accepts[] array — "
            "showing amount, network (CAIP-2), asset ID, and receiver address for each "
            "accepted chain. Returns payment_required=false if the resource is freely accessible. "
            "Mirrors `npx agentcash try <url>` for any MPP-gated endpoint, not just AlgoVoi's."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type":        "string",
                    "description": "Full https:// URL of the MPP-gated endpoint to probe.",
                },
                "method": {
                    "type":        "string",
                    "description": "HTTP method to use (default: GET). Use HEAD to avoid downloading a large body.",
                },
            },
            "required":             ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discover_resources",
        "description": (
            "Fetch the public AlgoVoi Bazaar catalog — all x402 and MPP payable resources "
            "listed by active tenants, including the agent-trust-bench endpoints. Each entry "
            "includes resource_id, price, accepted networks, and payment protocol details. "
            "Mirrors `npx agentcash try https://api.algovoi.co.uk` — no API key required."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "screen_recipient",
        "description": (
            "Pre-payment compliance screen: checks a recipient wallet address against "
            "OFSI / OFAC SDN / EU Consolidated sanctions lists plus AlgoVoi KYB status. "
            "Returns verdict ('allow' | 'block' | 'flag'), sanctions_clear, risk_tier, and "
            "reasons. Operates under SAMLA 2018 s.20 — reasons are intentionally generic; "
            "specific list matches are never disclosed. No API key required; rate-limited "
            "60/min. Call this before submitting any payment to an unknown counterparty."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient_address": {
                    "type": "string",
                    "description": "On-chain wallet address of the payment recipient (4–128 chars).",
                },
                "network": {
                    "type": "string",
                    "description": "Network key (e.g. 'algorand_mainnet', 'base_mainnet', 'solana_mainnet').",
                },
                "amount_microunits": {
                    "type": "integer",
                    "description": "Optional: payment amount in atomic units — used for risk-tier calculation.",
                },
                "asset": {
                    "type": "string",
                    "description": "Optional: asset identifier (e.g. '31566704' for Algorand USDC).",
                },
            },
            "required":             ["recipient_address", "network"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_compliance_attestation",
        "description": (
            "Fetch the operator's public compliance posture: active regulatory frameworks "
            "(UK MLRs 2017, SAMLA 2018 s.20, UK GDPR), live sanctions sources (OFSI, OFAC, "
            "EU), KYB gate status, audit chain heads (SHA-256 hash-chained ledger), and "
            "off-VM Object Lock shipment status. No API key required. Use to verify the "
            "platform's compliance state before processing high-value or regulated payments."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "compliance_trust_query",
        "description": (
            "Composite trust verdict (TRUSTED / PROVISIONAL / INSUFFICIENT_EVIDENCE / UNTRUSTED) "
            "over a chain of substrate receipts. Submit decoded receipt objects from "
            "screen_recipient (compliance_receipt field) and verify_payment "
            "(settlement_attestation field) to get a composite verdict covering the full "
            "pre-payment + post-settlement lifecycle. Returns composite_hash (deterministic, "
            "order-invariant SHA-256 over JCS-sorted rows) and a signed CtqResponse (EdDSA "
            "Ed25519 JWS). Empty receipts → INSUFFICIENT_EVIDENCE. Any DENY/REVERSED/"
            "COMPLIANCE_TERMINATED → UNTRUSTED. REFER/PENDING_FINALITY → PROVISIONAL. "
            "All ALLOW/SETTLED → TRUSTED. No API key required; rate-limited 30/min."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipts": {
                    "type":        "array",
                    "items":       {"type": "object"},
                    "description": (
                        "List of decoded receipt objects. Pass compliance_receipt from "
                        "screen_recipient and settlement_attestation from verify_payment. "
                        "Max 50 receipts per call."
                    ),
                    "maxItems":    50,
                },
            },
            "additionalProperties": False,
        },
    },
    # ── MPP subscription lifecycle (v1.3.0 — tempoxyz/mpp-specs#230) ──────────
    {
        "name": "try_mpp_subscription",
        "description": (
            "Probe a public MPP subscription URL (typically "
            "https://api.algovoi.co.uk/mpp/sub/{tenant_short_id}/{resource_id}) and "
            "parse the 402 dual-envelope (RFC 9457 problem+json or canonical x402 v2). "
            "Returns subscription-specific terms: amount, network, asset, payTo, "
            "periodCount, periodUnit, intent — so the agent can present the subscription "
            "schedule and price to the user before submitting a signed authority credential. "
            "No API key required."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type":        "string",
                    "description": "Full https:// URL of the MPP subscription endpoint.",
                },
            },
            "required":             ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_mpp_subscriptions",
        "description": (
            "List the tenant's MPP subscriptions. Returns each subscription's id, status "
            "(pending/active/cancelled/expired/revoked), resource_id, wallet_address, "
            "payment_network, amount, period, first_pull_tx_id, first_pull_finalized_at, "
            "next_due_at, and activated_at. Filter by status to narrow the set. Requires an "
            "admin-scope API key on the tenant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {
                    "type":        "string",
                    "description": "UUID of the tenant whose subscriptions to list.",
                },
                "status": {
                    "type":        "string",
                    "description": "Optional filter: pending / active / cancelled / expired / revoked.",
                },
                "limit": {
                    "type":        "integer",
                    "description": "Max subscriptions to return (1–200, default server-side).",
                },
            },
            "required":             ["tenant_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cancel_mpp_subscription",
        "description": (
            "Cancel an active MPP subscription. The next due renewal pull will not execute. "
            "The current period's access (already paid) is unaffected. Idempotent — calling "
            "cancel on an already-cancelled subscription is safe. Requires an admin-scope "
            "API key on the tenant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {
                    "type":        "string",
                    "description": "UUID of the tenant owning the subscription.",
                },
                "subscription_id": {
                    "type":        "string",
                    "description": "UUID of the MPP subscription to cancel.",
                },
            },
            "required":             ["tenant_id", "subscription_id"],
            "additionalProperties": False,
        },
    },
]


# ── Tool filtering (MCP_ENABLED_TOOLS env var) ────────────────────────────────

def _parse_enabled_tools(raw: Optional[str]) -> Optional[set[str]]:
    """Parse the comma-separated allow-list. ``None`` / empty = all tools."""
    if not raw or not raw.strip():
        return None
    names = {t.strip() for t in raw.split(",") if t.strip()}
    known = {t["name"] for t in TOOL_SCHEMAS}
    unknown = names - known
    if unknown:
        sys.stderr.write(
            f"[algovoi-mcp] warning: MCP_ENABLED_TOOLS contains unknown "
            f"tools: {sorted(unknown)} — ignoring\n"
        )
    return names & known


# ── Dispatch (validate → run → redact → audit) ────────────────────────────────

def _dispatch(
    client: AlgoVoiClient,
    webhook_secret_env: Optional[str],
    name: str,
    raw_args: dict,
) -> dict:
    """Validate args against the schema, run the tool, and redact output."""
    schema_cls = SCHEMAS_BY_TOOL.get(name)
    if schema_cls is None:
        raise ValueError(f"unknown tool: {name}")

    args: BaseModel = schema_cls.model_validate(raw_args)

    if name == "create_payment_link":
        result = tool_create_payment_link(client, args)         # type: ignore[arg-type]
    elif name == "verify_payment":
        result = tool_verify_payment(client, args)              # type: ignore[arg-type]
    elif name == "prepare_extension_payment":
        result = tool_prepare_extension_payment(client, args)   # type: ignore[arg-type]
    elif name == "verify_webhook":
        result = tool_verify_webhook(webhook_secret_env, args)  # type: ignore[arg-type]
    elif name == "list_networks":
        result = tool_list_networks(args)                       # type: ignore[arg-type]
    elif name == "generate_mpp_challenge":
        result = tool_generate_mpp_challenge(client, args)      # type: ignore[arg-type]
    elif name == "verify_mpp_receipt":
        result = tool_verify_mpp_receipt(client, args)          # type: ignore[arg-type]
    elif name == "verify_x402_proof":
        result = tool_verify_x402_proof(client, args)              # type: ignore[arg-type]
    elif name == "generate_x402_challenge":
        result = tool_generate_x402_challenge(client, args)        # type: ignore[arg-type]
    elif name == "generate_ap2_mandate":
        result = tool_generate_ap2_mandate(client, args)           # type: ignore[arg-type]
    elif name == "verify_ap2_payment":
        result = tool_verify_ap2_payment(client, args)             # type: ignore[arg-type]
    elif name == "fetch_agent_card":
        result = tool_fetch_agent_card(args)                       # type: ignore[arg-type]
    elif name == "send_a2a_message":
        result = tool_send_a2a_message(args)                       # type: ignore[arg-type]
    # Tier 2 — Standing-Authority Recurring Payments
    elif name == "create_recurring_authority":
        result = tool_create_recurring_authority(client, args)     # type: ignore[arg-type]
    elif name == "get_authority":
        result = tool_get_authority(client, args)                  # type: ignore[arg-type]
    elif name == "list_authorities":
        result = tool_list_authorities(client, args)               # type: ignore[arg-type]
    elif name == "confirm_authority":
        result = tool_confirm_authority(client, args)              # type: ignore[arg-type]
    elif name == "revoke_authority":
        result = tool_revoke_authority(client, args)               # type: ignore[arg-type]
    elif name == "pause_authority":
        result = tool_pause_authority(client, args)                # type: ignore[arg-type]
    elif name == "resume_authority":
        result = tool_resume_authority(client, args)               # type: ignore[arg-type]
    elif name == "manual_pull":
        result = tool_manual_pull(client, args)                            # type: ignore[arg-type]
    elif name == "try_mpp_endpoint":
        result = tool_try_mpp_endpoint(client, args)                       # type: ignore[arg-type]
    elif name == "discover_resources":
        result = tool_discover_resources(client, args)                     # type: ignore[arg-type]
    elif name == "screen_recipient":
        result = tool_screen_recipient(client, args)                       # type: ignore[arg-type]
    elif name == "get_compliance_attestation":
        result = tool_get_compliance_attestation(client, args)             # type: ignore[arg-type]
    elif name == "compliance_trust_query":
        result = tool_compliance_trust_query(client, args)                 # type: ignore[arg-type]
    elif name == "try_mpp_subscription":
        result = tool_try_mpp_subscription(client, args)                   # type: ignore[arg-type]
    elif name == "list_mpp_subscriptions":
        result = tool_list_mpp_subscriptions(client, args)                 # type: ignore[arg-type]
    elif name == "cancel_mpp_subscription":
        result = tool_cancel_mpp_subscription(client, args)                # type: ignore[arg-type]
    else:
        raise ValueError(f"unknown tool: {name}")

    # ALGOVOI_MODE=standard — strip substrate-only keys so the result matches
    # the bare x402 / MPP / AP2 standard shape. Default "substrate" passes through.
    if getattr(client, "mode", "substrate") == "standard":
        result = _strip_substrate(result)

    # §4.2 / §4.4 — redact sensitive keys + truncate long strings
    return scrub(result)


# ── Server factory ────────────────────────────────────────────────────────────

def build_server(
    client: AlgoVoiClient,
    webhook_secret_env: Optional[str],
    enabled_tools: Optional[set[str]] = None,
) -> Server:
    """Construct an MCP ``Server`` with the permitted subset of tools."""
    server  = Server("algovoi-mcp-server")
    allowed = enabled_tools if enabled_tools is not None else {t["name"] for t in TOOL_SCHEMAS}
    schemas = [t for t in TOOL_SCHEMAS if t["name"] in allowed]

    @server.list_tools()
    async def _list_tools() -> list[mcp_types.Tool]:
        return [
            mcp_types.Tool(
                name        = t["name"],
                description = t["description"],
                inputSchema = t["inputSchema"],
            )
            for t in schemas
        ]

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict) -> list[mcp_types.TextContent]:
        if name not in allowed:
            err = json.dumps(
                {"error": f"tool '{name}' is not enabled (MCP_ENABLED_TOOLS)"},
                indent=2,
            )
            log_call(
                tool_name   = name,
                args        = arguments or {},
                status      = "rejected",
                duration_ms = 0.0,
                error_code  = "ToolDisabled",
            )
            return [mcp_types.TextContent(type="text", text=err)]

        start = monotonic()
        try:
            result = _dispatch(client, webhook_secret_env, name, arguments or {})
            log_call(
                tool_name   = name,
                args        = arguments or {},
                status      = "ok",
                duration_ms = (monotonic() - start) * 1000,
            )
            payload = json.dumps(result, indent=2, default=str)
            return [mcp_types.TextContent(type="text", text=payload)]
        except ValidationError as exc:
            log_call(
                tool_name   = name,
                args        = arguments or {},
                status      = "rejected",
                duration_ms = (monotonic() - start) * 1000,
                error_code  = "ValidationError",
            )
            err = json.dumps(
                {"error": "invalid arguments", "detail": exc.errors()},
                indent=2,
                default=str,
            )
            return [mcp_types.TextContent(type="text", text=err)]
        except Exception as exc:
            log_call(
                tool_name   = name,
                args        = arguments or {},
                status      = "error",
                duration_ms = (monotonic() - start) * 1000,
                error_code  = type(exc).__name__,
            )
            err = json.dumps({"error": str(exc)}, indent=2)
            return [mcp_types.TextContent(type="text", text=err)]

    return server


# ── Stdio entry ───────────────────────────────────────────────────────────────

async def run_stdio() -> None:
    """Read env vars, build server, and run stdio transport."""
    api_key        = _require_env("ALGOVOI_API_KEY")
    api_base       = os.environ.get("ALGOVOI_API_BASE", "https://cloud.algovoi.co.uk")
    # Cloud mode: when API base targets AlgoVoi Cloud, tenant ID and payout addresses
    # are resolved server-side from the algv_ key — they are not required locally.
    is_cloud       = "cloud.algovoi.co.uk" in api_base
    tenant_id      = os.environ.get("ALGOVOI_TENANT_ID", "").strip() if is_cloud else _require_env("ALGOVOI_TENANT_ID")
    webhook_secret = os.environ.get("ALGOVOI_WEBHOOK_SECRET")
    enabled_tools  = _parse_enabled_tools(os.environ.get("MCP_ENABLED_TOOLS"))

    # Response model: substrate (default) | standard. Controls whether tool
    # results carry AlgoVoi substrate receipts or the bare standard shape.
    mode = os.environ.get("ALGOVOI_MODE", "substrate").strip().lower()
    if mode not in ("standard", "substrate"):
        sys.stderr.write(
            f"[algovoi-mcp] warning: invalid ALGOVOI_MODE={mode!r} — "
            "expected 'standard' or 'substrate'; defaulting to 'substrate'\n"
        )
        mode = "substrate"

    # Per-chain payout addresses. Per-chain vars take priority;
    # ALGOVOI_PAYOUT_ADDRESS acts as a universal fallback.
    # Testnet-specific vars (_TESTNET / _SEPOLIA / _DEVNET) allow separate
    # testnet payout wallets; if unset the mainnet address is reused.
    # In Cloud mode these are optional — the Cloud dashboard manages them.
    payout_fallback = os.environ.get("ALGOVOI_PAYOUT_ADDRESS", "").strip() or None
    chain_env = [
        # Mainnet
        ("algorand_mainnet", "ALGOVOI_PAYOUT_ALGORAND"),
        ("voi_mainnet",      "ALGOVOI_PAYOUT_VOI"),
        ("hedera_mainnet",   "ALGOVOI_PAYOUT_HEDERA"),
        ("stellar_mainnet",  "ALGOVOI_PAYOUT_STELLAR"),
        ("base_mainnet",     "ALGOVOI_PAYOUT_BASE"),
        ("solana_mainnet",   "ALGOVOI_PAYOUT_SOLANA"),
        ("tempo_mainnet",    "ALGOVOI_PAYOUT_TEMPO"),
        # Testnet — dedicated vars; fall back to mainnet sibling if unset
        ("algorand_testnet", "ALGOVOI_PAYOUT_ALGORAND_TESTNET"),
        ("voi_testnet",      "ALGOVOI_PAYOUT_VOI_TESTNET"),
        ("hedera_testnet",   "ALGOVOI_PAYOUT_HEDERA_TESTNET"),
        ("stellar_testnet",  "ALGOVOI_PAYOUT_STELLAR_TESTNET"),
        ("base_sepolia",     "ALGOVOI_PAYOUT_BASE_SEPOLIA"),
        ("solana_devnet",    "ALGOVOI_PAYOUT_SOLANA_DEVNET"),
        ("tempo_testnet",    "ALGOVOI_PAYOUT_TEMPO_TESTNET"),
        ("arc_testnet",      "ALGOVOI_PAYOUT_ARC_TESTNET"),
    ]
    # Mainnet → testnet sibling fallback map
    _mainnet_sibling = {
        "algorand_testnet": "algorand_mainnet",
        "voi_testnet":      "voi_mainnet",
        "hedera_testnet":   "hedera_mainnet",
        "stellar_testnet":  "stellar_mainnet",
        "base_sepolia":     "base_mainnet",
        "solana_devnet":    "solana_mainnet",
        "tempo_testnet":    "tempo_mainnet",
        "arc_testnet":      "base_mainnet",
    }
    payout_addresses: dict[str, str] = {}
    for key, env_var in chain_env:
        v = (os.environ.get(env_var, "").strip() or None) or payout_fallback
        if v:
            payout_addresses[key] = v
    # Second pass: fill unset testnet keys from mainnet sibling
    for testnet_key, mainnet_key in _mainnet_sibling.items():
        if testnet_key not in payout_addresses and mainnet_key in payout_addresses:
            payout_addresses[testnet_key] = payout_addresses[mainnet_key]
    if not is_cloud and not payout_addresses:
        sys.stderr.write(
            "\n[algovoi-mcp] no payout address configured.\n"
            "Set ALGOVOI_PAYOUT_ALGORAND, ALGOVOI_PAYOUT_VOI, ALGOVOI_PAYOUT_HEDERA,\n"
            "ALGOVOI_PAYOUT_STELLAR, ALGOVOI_PAYOUT_BASE, ALGOVOI_PAYOUT_SOLANA,\n"
            "ALGOVOI_PAYOUT_TEMPO (or ALGOVOI_PAYOUT_ADDRESS as a universal fallback).\n"
            "Testnet: ALGOVOI_PAYOUT_ALGORAND_TESTNET, _VOI_TESTNET, _HEDERA_TESTNET,\n"
            "  _STELLAR_TESTNET, _BASE_SEPOLIA, _SOLANA_DEVNET, _TEMPO_TESTNET, _ARC_TESTNET.\n\n"
        )
        raise SystemExit(2)

    client = AlgoVoiClient(
        api_base         = api_base,
        api_key          = api_key,
        tenant_id        = tenant_id,
        payout_addresses = payout_addresses,
        mode             = mode,
    )
    server = build_server(client, webhook_secret, enabled_tools)

    count = len(enabled_tools) if enabled_tools is not None else len(TOOL_SCHEMAS)
    sys.stderr.write(
        f"[algovoi-mcp] connected on stdio — {count} tools ready, "
        f"mode={mode}, webhook_secret={'set' if webhook_secret else 'unset'}\n"
    )

    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def _require_env(name: str) -> str:
    v = os.environ.get(name, "").strip()
    if not v:
        sys.stderr.write(
            f"\n[algovoi-mcp] missing required env var: {name}\n"
            "Set ALGOVOI_API_KEY, ALGOVOI_TENANT_ID, and at least one payout address.\n\n"
        )
        raise SystemExit(2)
    return v
