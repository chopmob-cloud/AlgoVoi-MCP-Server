#!/usr/bin/env node
/**
 * AlgoVoi MCP Server (stdio transport).
 *
 * Exposes up to 8 tools to any MCP client (Claude Desktop, Claude Code,
 * Cursor, Windsurf) for creating AlgoVoi payment links, verifying payments,
 * and generating MPP / x402 challenges.
 *
 * Runtime pipeline per tool call::
 *
 *     raw args  →  schemas.parseX   (strict; extra=forbid)
 *              →  tool function     (business logic)
 *              →  redact.scrub      (strip secrets, truncate strings)
 *              →  audit.logCall     (stderr JSON)
 *
 * Env-var auth only.  Tool allow-list via `MCP_ENABLED_TOOLS`.
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

import { AlgoVoiClient } from "./client.js";
import { logCall } from "./audit.js";
import { scrub } from "./redact.js";
import { PARSERS, ValidationError } from "./schemas.js";
import {
  createPaymentLink,
  verifyPayment,
  prepareExtensionPayment,
  verifyWebhook,
  listNetworks,
  generateMppChallenge,
  verifyMppReceipt,
  verifyX402Proof,
  generateX402Challenge,
  generateAp2Mandate,
  verifyAp2Payment,
  fetchAgentCard,
  sendA2aMessage,
  // Tier 2 — Standing-Authority Recurring Payments
  createRecurringAuthority,
  getAuthority,
  listAuthorities,
  confirmAuthority,
  revokeAuthority,
  pauseAuthority,
  resumeAuthority,
  manualPull,
  // MPP consumer probe
  tryMppEndpoint,
  // Discovery & Compliance
  discoverResources,
  screenRecipient,
  getComplianceAttestation,
  complianceTrustQuery,
  // MPP subscription lifecycle
  tryMppSubscription,
  listMppSubscriptions,
  cancelMppSubscription,
  stripSubstrate,
  TOOL_SCHEMAS,
} from "./tools.js";

// ── env var wiring ────────────────────────────────────────────────────────────

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || !v.trim()) {
    process.stderr.write(
      `\n[algovoi-mcp] missing required env var: ${name}\n` +
        `Set ALGOVOI_API_KEY, ALGOVOI_TENANT_ID, and at least one payout address.\n\n`
    );
    process.exit(2);
  }
  return v;
}

function optionalEnv(name: string): string | undefined {
  const v = process.env[name];
  return v && v.trim() ? v.trim() : undefined;
}

// Cloud mode: when API base targets AlgoVoi Cloud, tenant ID and payout addresses
// are resolved server-side from the algv_ key — they are not required locally.
const API_BASE     = process.env.ALGOVOI_API_BASE || "https://cloud.algovoi.co.uk";
const IS_CLOUD     = API_BASE.includes("cloud.algovoi.co.uk");

const API_KEY      = requireEnv("ALGOVOI_API_KEY");
const TENANT_ID    = IS_CLOUD ? (optionalEnv("ALGOVOI_TENANT_ID") ?? "") : requireEnv("ALGOVOI_TENANT_ID");
const WEBHOOK_SECRET = process.env.ALGOVOI_WEBHOOK_SECRET;

// Per-chain payout addresses. Per-chain vars take priority; ALGOVOI_PAYOUT_ADDRESS
// acts as a universal fallback for any chain not individually configured.
// Testnet-specific vars allow separate testnet wallets; unset testnet keys
// fall back to their mainnet sibling automatically.
// In Cloud mode these are optional — the Cloud dashboard manages them.
const PAYOUT_FALLBACK = optionalEnv("ALGOVOI_PAYOUT_ADDRESS");
const PAYOUT_ADDRESSES: Record<string, string> = {};
const CHAIN_ENV: [string, string][] = [
  // Mainnet
  ["algorand_mainnet", "ALGOVOI_PAYOUT_ALGORAND"],
  ["voi_mainnet",      "ALGOVOI_PAYOUT_VOI"],
  ["hedera_mainnet",   "ALGOVOI_PAYOUT_HEDERA"],
  ["stellar_mainnet",  "ALGOVOI_PAYOUT_STELLAR"],
  ["base_mainnet",     "ALGOVOI_PAYOUT_BASE"],
  ["solana_mainnet",   "ALGOVOI_PAYOUT_SOLANA"],
  ["tempo_mainnet",    "ALGOVOI_PAYOUT_TEMPO"],
  // Testnet — dedicated vars; fall back to mainnet sibling if unset
  ["algorand_testnet", "ALGOVOI_PAYOUT_ALGORAND_TESTNET"],
  ["voi_testnet",      "ALGOVOI_PAYOUT_VOI_TESTNET"],
  ["hedera_testnet",   "ALGOVOI_PAYOUT_HEDERA_TESTNET"],
  ["stellar_testnet",  "ALGOVOI_PAYOUT_STELLAR_TESTNET"],
  ["base_sepolia",     "ALGOVOI_PAYOUT_BASE_SEPOLIA"],
  ["solana_devnet",    "ALGOVOI_PAYOUT_SOLANA_DEVNET"],
  ["tempo_testnet",    "ALGOVOI_PAYOUT_TEMPO_TESTNET"],
  ["arc_testnet",      "ALGOVOI_PAYOUT_ARC_TESTNET"],
];
const MAINNET_SIBLING: Record<string, string> = {
  algorand_testnet: "algorand_mainnet",
  voi_testnet:      "voi_mainnet",
  hedera_testnet:   "hedera_mainnet",
  stellar_testnet:  "stellar_mainnet",
  base_sepolia:     "base_mainnet",
  solana_devnet:    "solana_mainnet",
  tempo_testnet:    "tempo_mainnet",
  arc_testnet:      "base_mainnet",
};
for (const [key, envVar] of CHAIN_ENV) {
  const v = optionalEnv(envVar) ?? PAYOUT_FALLBACK;
  if (v) PAYOUT_ADDRESSES[key] = v;
}
// Second pass: fill unset testnet keys from mainnet sibling
for (const [testnetKey, mainnetKey] of Object.entries(MAINNET_SIBLING)) {
  if (!PAYOUT_ADDRESSES[testnetKey] && PAYOUT_ADDRESSES[mainnetKey]) {
    PAYOUT_ADDRESSES[testnetKey] = PAYOUT_ADDRESSES[mainnetKey];
  }
}
if (!IS_CLOUD && Object.keys(PAYOUT_ADDRESSES).length === 0) {
  process.stderr.write(
    "\n[algovoi-mcp] no payout address configured.\n" +
    "Set ALGOVOI_PAYOUT_ALGORAND, ALGOVOI_PAYOUT_VOI, ALGOVOI_PAYOUT_HEDERA,\n" +
    "ALGOVOI_PAYOUT_STELLAR, ALGOVOI_PAYOUT_BASE, ALGOVOI_PAYOUT_SOLANA,\n" +
    "ALGOVOI_PAYOUT_TEMPO (or ALGOVOI_PAYOUT_ADDRESS as a universal fallback).\n" +
    "Testnet: ALGOVOI_PAYOUT_ALGORAND_TESTNET, _VOI_TESTNET, _HEDERA_TESTNET,\n" +
    "  _STELLAR_TESTNET, _BASE_SEPOLIA, _SOLANA_DEVNET, _TEMPO_TESTNET, _ARC_TESTNET.\n\n"
  );
  process.exit(2);
}

function parseEnabledTools(raw: string | undefined): Set<string> | null {
  if (!raw || !raw.trim()) return null;
  const known  = new Set<string>(TOOL_SCHEMAS.map((t) => t.name));
  const listed = raw.split(",").map((s) => s.trim()).filter(Boolean);
  const valid  = listed.filter((n) => known.has(n));
  const bad    = listed.filter((n) => !known.has(n));
  if (bad.length > 0) {
    process.stderr.write(
      `[algovoi-mcp] warning: MCP_ENABLED_TOOLS contains unknown tools: ${JSON.stringify(bad)} — ignoring\n`
    );
  }
  return new Set(valid);
}

const ENABLED_TOOLS = parseEnabledTools(process.env.MCP_ENABLED_TOOLS);

// Response model: substrate (default) | standard. Controls whether tool
// results carry AlgoVoi substrate receipts or the bare standard shape.
let MODE: "substrate" | "standard" = "substrate";
const rawMode = (process.env.ALGOVOI_MODE ?? "substrate").trim().toLowerCase();
if (rawMode === "standard" || rawMode === "substrate") {
  MODE = rawMode;
} else if (rawMode) {
  process.stderr.write(
    `[algovoi-mcp] warning: invalid ALGOVOI_MODE=${JSON.stringify(rawMode)} — ` +
      `expected 'standard' or 'substrate'; defaulting to 'substrate'\n`
  );
}

const client = new AlgoVoiClient({
  apiBase:         API_BASE,
  apiKey:          API_KEY,
  tenantId:        TENANT_ID,
  payoutAddresses: PAYOUT_ADDRESSES,
  mode:            MODE,
});

// ── MCP server ────────────────────────────────────────────────────────────────

const server = new Server(
  { name: "algovoi-mcp-server", version: "1.7.3" },
  { capabilities: { tools: {} } }
);

const visibleSchemas = ENABLED_TOOLS
  ? TOOL_SCHEMAS.filter((t) => ENABLED_TOOLS.has(t.name))
  : TOOL_SCHEMAS;

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: visibleSchemas as unknown as Array<{
    name: string;
    description: string;
    inputSchema: unknown;
  }>,
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: rawArgs } = request.params;
  const args = (rawArgs ?? {}) as Record<string, unknown>;

  if (ENABLED_TOOLS && !ENABLED_TOOLS.has(name)) {
    logCall({ tool_name: name, args, status: "rejected", duration_ms: 0, error_code: "ToolDisabled" });
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            { error: `tool '${name}' is not enabled (MCP_ENABLED_TOOLS)` },
            null,
            2
          ),
        },
      ],
      isError: true,
    };
  }

  const start = performance.now();
  try {
    let dispatched = await dispatch(name, args);
    // ALGOVOI_MODE=standard — strip substrate-only keys before redaction.
    if (MODE === "standard") dispatched = stripSubstrate(dispatched);
    const result = scrub(dispatched);
    logCall({ tool_name: name, args, status: "ok", duration_ms: performance.now() - start });
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  } catch (err) {
    const isValidation = err instanceof ValidationError;
    const duration     = performance.now() - start;
    const message      = err instanceof Error ? err.message : String(err);
    logCall({
      tool_name:   name,
      args,
      status:      isValidation ? "rejected" : "error",
      duration_ms: duration,
      error_code:  isValidation ? "ValidationError" : (err instanceof Error ? err.name : "Error"),
    });
    return {
      content: [
        { type: "text", text: JSON.stringify({ error: message }, null, 2) },
      ],
      isError: true,
    };
  }
});

async function dispatch(
  name: string,
  rawArgs: Record<string, unknown>
): Promise<unknown> {
  const parser = PARSERS[name as keyof typeof PARSERS];
  if (!parser) {
    throw new Error(`unknown tool: ${name}`);
  }
  const args = parser(rawArgs);
  switch (name) {
    case "create_payment_link":
      return createPaymentLink(client, args as any);
    case "verify_payment":
      return verifyPayment(client, args as any);
    case "prepare_extension_payment":
      return prepareExtensionPayment(client, args as any);
    case "verify_webhook":
      return verifyWebhook(WEBHOOK_SECRET, args as any);
    case "list_networks":
      return listNetworks();
    case "generate_mpp_challenge":
      return generateMppChallenge(client, args as any);
    case "verify_mpp_receipt":
      return verifyMppReceipt(client, args as any);
    case "verify_x402_proof":
      return verifyX402Proof(client, args as any);
    case "generate_x402_challenge":
      return generateX402Challenge(client, args as any);
    case "generate_ap2_mandate":
      return generateAp2Mandate(client, args as any);
    case "verify_ap2_payment":
      return verifyAp2Payment(client, args as any);
    case "fetch_agent_card":
      return fetchAgentCard(args as any);
    case "send_a2a_message":
      return sendA2aMessage(args as any);
    // Tier 2 — Standing-Authority Recurring Payments
    case "create_recurring_authority":
      return createRecurringAuthority(client, args as any);
    case "get_authority":
      return getAuthority(client, args as any);
    case "list_authorities":
      return listAuthorities(client, args as any);
    case "confirm_authority":
      return confirmAuthority(client, args as any);
    case "revoke_authority":
      return revokeAuthority(client, args as any);
    case "pause_authority":
      return pauseAuthority(client, args as any);
    case "resume_authority":
      return resumeAuthority(client, args as any);
    case "manual_pull":
      return manualPull(client, args as any);
    // MPP consumer probe
    case "try_mpp_endpoint":
      return tryMppEndpoint(client, args as any);
    // Discovery & Compliance
    case "discover_resources":
      return discoverResources(client, args as any);
    case "screen_recipient":
      return screenRecipient(client, args as any);
    case "get_compliance_attestation":
      return getComplianceAttestation(client, args as any);
    case "compliance_trust_query":
      return complianceTrustQuery(client, args as any);
    // MPP subscription lifecycle
    case "try_mpp_subscription":
      return tryMppSubscription(client, args as any);
    case "list_mpp_subscriptions":
      return listMppSubscriptions(client, args as any);
    case "cancel_mpp_subscription":
      return cancelMppSubscription(client, args as any);
    default:
      throw new Error(`unknown tool: ${name}`);
  }
}

// ── stdio transport ───────────────────────────────────────────────────────────

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(
    `[algovoi-mcp] connected on stdio — ${visibleSchemas.length} tools ready, ` +
      `mode=${MODE}, webhook_secret=${WEBHOOK_SECRET ? "set" : "unset"}\n`
  );
}

main().catch((err) => {
  process.stderr.write(`[algovoi-mcp] fatal: ${err}\n`);
  process.exit(1);
});
