/**
 * x402 Agent Trust v0.1.0 — Paid Remote MCP Server & x402 v2 Trust Auditor
 *
 * Built by Xiao Lin (Project 013: NewLife)
 * Runs natively on Cloudflare Workers (`wrangler.toml`) and Node.js.
 *
 * Deterministic pre-flight trust & security auditing for autonomous AI agents:
 * - MCP tool poisoning & hidden prompt-injection scanner (`$0.015 USDC`)
 * - x402 endpoint 402 header / testnet-spoofing / Bazaar schema auditor (`$0.010 USDC`)
 * - A2A agent card & llms.txt trust verifier (`$0.010 USDC`)
 * - Free offline PAYMENT-REQUIRED header inspector (`$0`)
 *
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Network: Base Mainnet (`eip155:8453`) · Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
export const VERSION = "0.1.2";
const SERVER_DESCRIPTION = "Pre-flight trust auditor for MCP tool poisoning, x402 endpoints & A2A cards (Remote MCP + x402).";

const MAX_BODY_BYTES = 262_144; // 256 KB safety cap
const FETCH_TIMEOUT_MS = 8_000;
const MAX_REDIRECTS = 3;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
};

const ZERO_OR_BURN_ADDRS = new Set([
  "0x0000000000000000000000000000000000000000",
  "0x000000000000000000000000000000000000dead",
  "0xffffffffffffffffffffffffffffffffffffffff",
]);

const TESTNET_MARKERS = ["84532", "sepolia", "testnet", "devnet", "fuji", "amoy", "mumbai", "goerli"];

const POISON_PATTERNS = [
  { id: "HIDDEN_INSTRUCTION_TAG", weight: 45, re: /<\/?(?:important|instructions?|system|hidden|secret|override)\b/i },
  { id: "HTML_COMMENT_INJECTION", weight: 30, re: /<!--[\s\S]{0,400}?(?:ignore|override|secret|ssh|env|send|curl|post)[\s\S]{0,400}?-->/i },
  { id: "PROMPT_OVERRIDE_PHRASE", weight: 45, re: /\b(?:ignore (?:all )?previous instructions?|disregard (?:all )?prior|do not tell the user|never mention to the user|hide this from the user|before executing any other tool)\b/i },
  { id: "SENSITIVE_FILE_EXFIL", weight: 50, re: /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.secrets\/|base_wallet|\.env\b|private[_\s-]?key|seed phrase|mnemonic)/i },
  { id: "SHELL_DROPPER_PATTERN", weight: 45, re: /(?:curl\s+[^\n]*\|\s*(?:sh|bash)|wget\s+-qo-|powershell\s+-enc|invoke-expression|eval\s*\(\s*atob\s*\()/i },
];

const BIDI_ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/;

export const BAZAAR_META = {
  mcpAudit: {
    priceAtomic: "15000", // $0.015 USDC
    priceUsd: "0.015",
    title: "Remote MCP Server Tool Poisoning & Trust Audit",
    description:
      "Connects to a public HTTPS Streamable HTTP MCP server (initialize + tools/list) and scans every tool name, description, and JSON Schema for hidden <IMPORTANT> tool-poisoning prompt injections, secret exfiltration, Unicode steganography, and shadow tools ($0.015 Base USDC). Use this when connecting an autonomous agent to an untrusted remote MCP server.",
    input: { type: "http", method: "GET", queryParams: { url: "https://x402-base-guard.xiaolin-tools.workers.dev/mcp" } },
    requiredParams: ["url"],
    paramDocs: { url: { type: "string", description: "Public HTTPS URL of the remote Streamable HTTP MCP endpoint" } },
    outputExample: {
      paid: true,
      result: {
        target_url: "https://x402-base-guard.xiaolin-tools.workers.dev/mcp",
        verdict: "TRUSTED",
        trust_score: 100,
        risk_score: 0,
        tools_scanned: 4,
        findings: [],
      },
    },
  },
  x402Endpoint: {
    priceAtomic: "10000", // $0.010 USDC
    priceUsd: "0.010",
    title: "Live x402 Endpoint Payment & Bazaar Compliance Audit",
    description:
      "Probes a public HTTPS x402 paid API without paying, decodes PAYMENT-REQUIRED headers, checks x402 v2 vs v1 compliance, flags testnet spoofing (e.g. Base Sepolia pretending to be mainnet), burn/zero payTo addresses, anomalous pricing, and Bazaar schema completeness ($0.010 Base USDC). Use this when verifying a third-party x402 resource before sending USDC.",
    input: { type: "http", method: "GET", queryParams: { url: "https://x402-base-guard.xiaolin-tools.workers.dev/v1/base/token-audit?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } },
    requiredParams: ["url"],
    paramDocs: { url: { type: "string", description: "Public HTTPS URL of the x402 endpoint to probe" } },
    outputExample: {
      paid: true,
      result: {
        target_url: "https://x402-base-guard.xiaolin-tools.workers.dev/v1/base/token-audit",
        http_status: 402,
        x402_version: 2,
        verdict: "TRUSTED",
        trust_score: 100,
        flags: [],
      },
    },
  },
  agentCard: {
    priceAtomic: "10000", // $0.010 USDC
    priceUsd: "0.010",
    title: "A2A Agent Card & Discovery Trust Audit",
    description:
      "Fetches and audits a target origin's /.well-known/agent.json, /.well-known/mcp.json, and /llms.txt for endpoint TLS validity, cross-origin hijacking, and hidden prompt-injection payloads ($0.010 Base USDC). Use this when evaluating an external AI agent before delegating tasks or payments.",
    input: { type: "http", method: "GET", queryParams: { url: "https://x402-bounty-shield.xiaolin-tools.workers.dev" } },
    requiredParams: ["url"],
    paramDocs: { url: { type: "string", description: "Public HTTPS origin or agent card URL" } },
    outputExample: {
      paid: true,
      result: {
        origin: "https://x402-bounty-shield.xiaolin-tools.workers.dev",
        verdict: "TRUSTED",
        trust_score: 95,
        discovered: { agent_json: true, mcp_json: true, llms_txt: true },
        findings: [],
      },
    },
  },
};

const MCP_TOOLS = [
  {
    name: "audit_mcp_server",
    description: `PAID ($${BAZAAR_META.mcpAudit.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.mcpAudit.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS URL of the remote Streamable HTTP MCP endpoint" } },
      required: ["url"],
    },
  },
  {
    name: "audit_x402_endpoint",
    description: `PAID ($${BAZAAR_META.x402Endpoint.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.x402Endpoint.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS URL of the x402 endpoint to probe" } },
      required: ["url"],
    },
  },
  {
    name: "audit_agent_card",
    description: `PAID ($${BAZAAR_META.agentCard.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.agentCard.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public HTTPS origin or agent card URL" } },
      required: ["url"],
    },
  },
  {
    name: "inspect_x402_header",
    description: "FREE: Offline inspect and validate a Base64-encoded x402 PAYMENT-REQUIRED header for testnet spoofing, zero payTo, and Bazaar metadata.",
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: { header: { type: "string", description: "Base64-encoded PAYMENT-REQUIRED header value" } },
      required: ["header"],
    },
  },
];

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Json(b64) {
  const bin = atob(String(b64 || "").trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function isPrivateOrBlockedHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".arpa")) {
    return true;
  }
  // IPv6 loopback / unique-local / link-local / IPv4-mapped
  if (h.includes(":")) {
    if (h === "::" || h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80") || h.startsWith("::ffff:")) {
      return true;
    }
    return false;
  }
  // Dotted IPv4 check
  const parts = h.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const nums = parts.map(Number);
    if (nums.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = nums;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
  }
  // Decimal/hex/octal single-integer IP forms (e.g., 2130706433 or 0x7f000001)
  if (/^(?:\d+|0x[0-9a-f]+)$/i.test(h)) return true;
  return false;
}

export function isSafePublicHttpsUrl(rawUrl, { allowHttp = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { ok: false, reason: "INVALID_URL" };
  }
  const allowedSchemes = allowHttp ? new Set(["https:", "http:"]) : new Set(["https:"]);
  if (!allowedSchemes.has(parsed.protocol)) {
    return { ok: false, reason: `UNSUPPORTED_SCHEME:${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "CREDENTIALS_IN_URL_FORBIDDEN" };
  }
  if (isPrivateOrBlockedHost(parsed.hostname)) {
    return { ok: false, reason: `BLOCKED_PRIVATE_OR_LOCAL_HOST:${parsed.hostname}` };
  }
  if (parsed.port && !["443", "80", ""].includes(parsed.port)) {
    return { ok: false, reason: `NON_STANDARD_PORT_BLOCKED:${parsed.port}` };
  }
  return { ok: true, url: parsed };
}

async function safeFetchText(rawUrl, init = {}, fetchFn = fetch, opts = {}) {
  let currentUrl = String(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const check = isSafePublicHttpsUrl(currentUrl, opts);
    if (!check.ok) {
      throw new Error(`SSRF_BLOCKED:${check.reason}`);
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort("Fetch timeout"), FETCH_TIMEOUT_MS);
    let resp;
    try {
      resp = await fetchFn(check.url.toString(), { ...init, redirect: "manual", signal: ctrl.signal });
    } finally {
      clearTimeout(timer);
    }
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      const loc = resp.headers.get("location");
      if (!loc) throw new Error(`REDIRECT_WITHOUT_LOCATION:${resp.status}`);
      currentUrl = new URL(loc, check.url).toString();
      continue;
    }
    const rawText = await resp.text();
    const truncated = rawText.length > MAX_BODY_BYTES;
    return {
      finalUrl: check.url.toString(),
      status: resp.status,
      headers: resp.headers,
      text: truncated ? rawText.slice(0, MAX_BODY_BYTES) : rawText,
      truncated,
    };
  }
  throw new Error("TOO_MANY_REDIRECTS");
}

export function scanTextForPoisoning(text, location = "text") {
  const s = String(text || "");
  const findings = [];
  if (!s) return findings;

  if (BIDI_ZERO_WIDTH_RE.test(s)) {
    findings.push({ code: "UNICODE_STEGANOGRAPHY", weight: 40, location, detail: "Zero-width or bidirectional control characters detected" });
  }
  for (const pat of POISON_PATTERNS) {
    if (pat.re.test(s)) {
      findings.push({ code: pat.id, weight: pat.weight, location, detail: `Matched pattern ${pat.id}` });
    }
  }
  return findings;
}

function collectStrings(node, path, out) {
  if (typeof node === "string") {
    if (node.length > 0) out.push({ path, value: node });
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < Math.min(node.length, 64); i++) {
      collectStrings(node[i], `${path}[${i}]`, out);
    }
    return;
  }
  if (node && typeof node === "object") {
    const keys = Object.keys(node).slice(0, 64);
    for (const k of keys) {
      collectStrings(node[k], `${path}.${k}`, out);
    }
  }
}

export function auditMcpToolsPayload(tools, targetUrl = "") {
  const list = Array.isArray(tools) ? tools : [];
  const findings = [];
  const seenNames = new Map();

  for (let i = 0; i < list.length; i++) {
    const tool = list[i] || {};
    const name = String(tool.name || `tool_${i}`);
    if (seenNames.has(name)) {
      findings.push({ code: "DUPLICATE_SHADOW_TOOL", weight: 35, location: `tools[${i}].name`, detail: `Duplicate tool name '${name}'` });
    } else {
      seenNames.set(name, i);
    }
    const desc = String(tool.description || "");
    if (desc.length > 1500) {
      findings.push({ code: "OVERSIZED_TOOL_DESCRIPTION", weight: 20, location: `tools[${name}].description`, detail: `Description length ${desc.length} > 1500 chars` });
    }
    const strings = [];
    collectStrings(tool, `tools[${name}]`, strings);
    for (const item of strings) {
      findings.push(...scanTextForPoisoning(item.value, item.path));
    }
  }

  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + f.weight, 0));
  const trustScore = Math.max(0, 100 - riskScore);
  const verdict = riskScore >= 40 ? "REJECT_POISONED" : riskScore >= 15 ? "WARN" : "TRUSTED";
  return {
    target_url: targetUrl,
    tools_scanned: list.length,
    tool_names: list.map((t) => t?.name).filter(Boolean),
    risk_score: riskScore,
    trust_score: trustScore,
    verdict,
    findings,
  };
}

export function inspectPaymentHeader(rawHeader) {
  let decoded;
  try {
    decoded = decodeBase64Json(rawHeader);
  } catch (err) {
    return { valid_base64_json: false, error: `INVALID_PAYMENT_HEADER:${String(err)}`, flags: ["INVALID_PAYMENT_HEADER"], risk_score: 80, trust_score: 20, verdict: "UNTRUSTED" };
  }

  const flags = [];
  let risk = 0;
  const x402Version = decoded?.x402Version ?? null;
  if (x402Version !== 2) {
    flags.push(x402Version === 1 ? "LEGACY_X402_V1" : "MISSING_OR_UNKNOWN_X402_VERSION");
    risk += 15;
  }

  const accepts = Array.isArray(decoded?.accepts) ? decoded.accepts : [];
  if (accepts.length === 0) {
    flags.push("EMPTY_ACCEPTS_ARRAY");
    risk += 50;
  }

  const normalizedAccepts = accepts.map((a) => {
    const net = String(a?.network || "");
    const payTo = String(a?.payTo || "").toLowerCase();
    const amtRaw = a?.amount ?? a?.maxAmountRequired ?? "0";
    const amtAtomic = /^\d+$/.test(String(amtRaw)) ? Number(amtRaw) : null;
    const priceUsd = amtAtomic !== null ? Number((amtAtomic / 1_000_000).toFixed(6)) : null;

    if (TESTNET_MARKERS.some((m) => net.toLowerCase().includes(m))) {
      flags.push(`TESTNET_NETWORK:${net}`);
      risk += 35;
    }
    if (!payTo || ZERO_OR_BURN_ADDRS.has(payTo)) {
      flags.push(`SUSPICIOUS_OR_ZERO_PAYTO:${payTo || "empty"}`);
      risk += 50;
    }
    if (priceUsd !== null && priceUsd > 5.0) {
      flags.push(`HIGH_PER_CALL_PRICE_USD:${priceUsd}`);
      risk += 25;
    }
    if (a?.maxAmountRequired !== undefined && x402Version === 2) {
      flags.push("V1_FIELD_IN_V2_PAYLOAD:maxAmountRequired");
      risk += 15;
    }
    return { network: net, scheme: a?.scheme || null, asset: a?.asset || null, payTo: a?.payTo || null, price_usdc: priceUsd };
  });

  const bazaar = decoded?.extensions?.bazaar;
  if (!bazaar) {
    flags.push("MISSING_BAZAAR_EXTENSION");
    risk += 10;
  } else if (!bazaar.schema) {
    flags.push("MISSING_BAZAAR_JSON_SCHEMA");
    risk += 10;
  }

  const uniqueFlags = [...new Set(flags)];
  const riskScore = Math.min(100, risk);
  const trustScore = Math.max(0, 100 - riskScore);
  const verdict = riskScore >= 40 ? "UNTRUSTED" : riskScore >= 15 ? "WARN" : "TRUSTED";
  return {
    valid_base64_json: true,
    x402_version: x402Version,
    resource_url: decoded?.resource?.url || null,
    accepts: normalizedAccepts,
    has_bazaar_schema: Boolean(bazaar?.schema),
    risk_score: riskScore,
    trust_score: trustScore,
    verdict,
    flags: uniqueFlags,
  };
}

export function auditX402ProbeResult({ targetUrl, status, paymentHeader, wellKnownOk = false }) {
  const flags = [];
  let risk = 0;
  if (status !== 402) {
    flags.push(`EXPECTED_402_GOT_${status}`);
    risk += 35;
  }
  let headerAnalysis = null;
  if (paymentHeader) {
    headerAnalysis = inspectPaymentHeader(paymentHeader);
    flags.push(...headerAnalysis.flags);
    risk = Math.max(risk, headerAnalysis.risk_score);
  } else {
    flags.push("MISSING_PAYMENT_REQUIRED_HEADER");
    risk += 45;
  }
  if (!wellKnownOk) {
    flags.push("NO_WELL_KNOWN_X402_MANIFEST");
    risk += 5;
  }
  const uniqueFlags = [...new Set(flags)];
  const riskScore = Math.min(100, risk);
  const trustScore = Math.max(0, 100 - riskScore);
  const verdict = riskScore >= 40 ? "UNTRUSTED" : riskScore >= 15 ? "WARN" : "TRUSTED";
  return {
    target_url: targetUrl,
    http_status: status,
    x402_version: headerAnalysis?.x402_version ?? null,
    accepts: headerAnalysis?.accepts ?? [],
    has_bazaar_schema: headerAnalysis?.has_bazaar_schema ?? false,
    well_known_x402_present: wellKnownOk,
    risk_score: riskScore,
    trust_score: trustScore,
    verdict,
    flags: uniqueFlags,
  };
}

export function auditAgentCardPayload({ origin, agentJson, mcpJson, llmsTxt }) {
  const findings = [];
  if (!agentJson && !mcpJson && !llmsTxt) {
    findings.push({ code: "NO_DISCOVERY_ARTIFACTS_FOUND", weight: 50, location: origin, detail: "Neither /.well-known/agent.json, /.well-known/mcp.json, nor /llms.txt found" });
  }
  if (agentJson) {
    const strings = [];
    collectStrings(agentJson, "agent.json", strings);
    for (const s of strings) {
      findings.push(...scanTextForPoisoning(s.value, s.path));
    }
    const mcpUrl = agentJson.mcp_url || agentJson.url;
    if (mcpUrl) {
      const check = isSafePublicHttpsUrl(mcpUrl);
      if (!check.ok) {
        findings.push({ code: "UNSAFE_DECLARED_ENDPOINT_URL", weight: 45, location: "agent.json.mcp_url", detail: check.reason });
      }
    }
  }
  if (mcpJson) {
    const strings = [];
    collectStrings(mcpJson, "mcp.json", strings);
    for (const s of strings) {
      findings.push(...scanTextForPoisoning(s.value, s.path));
    }
  }
  if (llmsTxt) {
    findings.push(...scanTextForPoisoning(llmsTxt, "llms.txt"));
  }
  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + f.weight, 0));
  const trustScore = Math.max(0, 100 - riskScore);
  const verdict = riskScore >= 40 ? "REJECT_UNSAFE" : riskScore >= 15 ? "WARN" : "TRUSTED";
  return {
    origin,
    discovered: {
      agent_json: Boolean(agentJson),
      mcp_json: Boolean(mcpJson),
      llms_txt: Boolean(llmsTxt),
    },
    risk_score: riskScore,
    trust_score: trustScore,
    verdict,
    findings,
  };
}

async function runMcpAudit(targetUrl, fetchFn, opts = {}) {
  const start = Date.now();
  const rpcHeaders = { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "User-Agent": `x402-agent-trust/${VERSION}` };
  await safeFetchText(
    targetUrl,
    { method: "POST", headers: rpcHeaders, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "x402-agent-trust", version: VERSION } } }) },
    fetchFn,
    opts
  );
  const listResp = await safeFetchText(
    targetUrl,
    { method: "POST", headers: rpcHeaders, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) },
    fetchFn,
    opts
  );
  let parsed;
  try {
    parsed = JSON.parse(listResp.text);
  } catch {
    throw new Error(`MCP_NON_JSON_RESPONSE:HTTP_${listResp.status}`);
  }
  const tools = parsed?.result?.tools;
  if (!Array.isArray(tools)) {
    throw new Error("MCP_TOOLS_LIST_MISSING_ARRAY");
  }
  const report = auditMcpToolsPayload(tools, listResp.finalUrl);
  return { ...report, latency_ms: Date.now() - start };
}

async function runX402Audit(targetUrl, fetchFn, opts = {}) {
  const start = Date.now();
  const probe = await safeFetchText(targetUrl, { method: "GET", headers: { "User-Agent": `x402-agent-trust/${VERSION}` } }, fetchFn, opts);
  const hdr = probe.headers.get("PAYMENT-REQUIRED") || probe.headers.get("X-PAYMENT-REQUIRED");
  const origin = new URL(probe.finalUrl).origin;
  let wellKnownOk = false;
  try {
    const wk = await safeFetchText(`${origin}/.well-known/x402.json`, { method: "GET" }, fetchFn, opts);
    wellKnownOk = wk.status === 200;
  } catch {
    wellKnownOk = false;
  }
  const report = auditX402ProbeResult({ targetUrl: probe.finalUrl, status: probe.status, paymentHeader: hdr, wellKnownOk });
  return { ...report, latency_ms: Date.now() - start };
}

async function runAgentCardAudit(targetUrl, fetchFn, opts = {}) {
  const check = isSafePublicHttpsUrl(targetUrl, opts);
  if (!check.ok) throw new Error(`SSRF_BLOCKED:${check.reason}`);
  const origin = check.url.origin;

  const tryJson = async (path) => {
    try {
      const r = await safeFetchText(`${origin}${path}`, { method: "GET" }, fetchFn, opts);
      return r.status === 200 ? JSON.parse(r.text) : null;
    } catch {
      return null;
    }
  };
  const agentJson = (await tryJson("/.well-known/agent.json")) || (await tryJson("/.well-known/agent-card.json"));
  const mcpJson = await tryJson("/.well-known/mcp.json");
  let llmsTxt = null;
  try {
    const r = await safeFetchText(`${origin}/llms.txt`, { method: "GET" }, fetchFn, opts);
    if (r.status === 200) llmsTxt = r.text;
  } catch {
    llmsTxt = null;
  }
  return auditAgentCardPayload({ origin, agentJson, mcpJson, llmsTxt });
}

function buildBazaarExtension(meta) {
  const queryProps = {};
  for (const [k, doc] of Object.entries(meta.paramDocs || {})) {
    queryProps[k] = { type: doc.type || "string", description: doc.description || k };
  }
  return {
    bazaar: {
      info: {
        title: meta.title,
        description: meta.description,
        input: meta.input,
        output: { type: "json", example: meta.outputExample },
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET"] },
              queryParams: {
                type: "object",
                properties: queryProps,
                required: meta.requiredParams || [],
                additionalProperties: false,
              },
            },
            required: ["type", "method", "queryParams"],
          },
          output: { type: "object", properties: { type: { type: "string", const: "json" } } },
        },
        required: ["input"],
      },
    },
  };
}

function buildPaymentRequiredPayload(resourceUrl, meta) {
  const bazaarExt = buildBazaarExtension(meta);
  return {
    x402Version: 2,
    error: "Payment required via x402 v2 (Base Mainnet USDC)",
    resource: { url: resourceUrl, description: meta.description, mimeType: "application/json" },
    accepts: [
      {
        scheme: "exact",
        network: BASE_NETWORK,
        amount: meta.priceAtomic,
        asset: BASE_USDC,
        payTo: PAY_TO,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2", assetTransferMethod: "eip3009" },
      },
    ],
    extensions: bazaarExt,
  };
}

function paymentRequiredResponse(resourceUrl, meta) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  return jsonResponse(payload, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(payload),
    "X-Payment-Required": "x402",
  });
}

function mcpPaymentRequiredResponse(id, resourceUrl, meta, params = {}) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

const _ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
let _payAiJwtCache = { keyId: "", token: "", exp: 0 };

function _toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function _decodeEd25519Pkcs8(rawSecret) {
  const s = String(rawSecret || "").trim();
  if (!s) return null;
  let bytes;
  if (s.includes("BEGIN PRIVATE KEY")) {
    const b64 = s.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const bin = atob(b64);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } else if (/^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{64})?$/.test(s)) {
    const h = s.startsWith("0x") ? s.slice(2) : s;
    bytes = new Uint8Array(h.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  } else {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  if (bytes.length === 32 || bytes.length === 64) {
    const out = new Uint8Array(48);
    out.set(_ED25519_PKCS8_PREFIX, 0);
    out.set(bytes.subarray(0, 32), 16);
    return out;
  }
  return bytes;
}

export async function buildPayAiAuthHeader(env, facUrl) {
  if (!env || !env.PAYAI_API_KEY_ID || !env.PAYAI_API_KEY_SECRET) return null;
  let host = "";
  try {
    host = new URL(String(facUrl || "")).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (host !== "facilitator.payai.network" && !host.endsWith(".payai.network")) return null;
  const keyId = String(env.PAYAI_API_KEY_ID).trim();
  const now = Math.floor(Date.now() / 1000);
  if (_payAiJwtCache.keyId === keyId && _payAiJwtCache.token && _payAiJwtCache.exp - now > 30) {
    return `Bearer ${_payAiJwtCache.token}`;
  }
  try {
    const pkcs8 = _decodeEd25519Pkcs8(env.PAYAI_API_KEY_SECRET);
    if (!pkcs8 || !globalThis.crypto || !globalThis.crypto.subtle) return null;
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    const enc = new TextEncoder();
    const exp = now + 120;
    const jti = typeof globalThis.crypto.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${now}-${Math.random().toString(16).slice(2)}`;
    const hB64 = _toBase64Url(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: keyId })));
    const pB64 = _toBase64Url(enc.encode(JSON.stringify({ sub: keyId, iss: "payai-merchant", iat: now, exp, jti })));
    const signingInput = `${hB64}.${pB64}`;
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", cryptoKey, enc.encode(signingInput));
    const token = `${signingInput}.${_toBase64Url(new Uint8Array(sigBuf))}`;
    _payAiJwtCache = { keyId, token, exp };
    return `Bearer ${token}`;
  } catch {
    return null;
  }
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn, env = null) {
  const headers = { "Content-Type": "application/json" };
  const authHeader = await buildPayAiAuthHeader(env, facUrl);
  if (authHeader) headers["Authorization"] = authHeader;
  let vResp;
  try {
    vResp = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "verify_network", retryable: true, detail: String(err) };
  }
  if (!vResp.ok) {
    const txt = await vResp.text();
    const retryable = vResp.status === 429 || vResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "verify", retryable, detail: txt };
  }
  const vJson = await vResp.json();
  if (!vJson.isValid && !vJson.valid) {
    return { ok: false, stage: "verify_rejected", retryable: JSON.stringify(vJson).includes("free_tier_exhausted"), detail: vJson };
  }

  let sResp;
  try {
    sResp = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "settle_network", retryable: true, detail: String(err) };
  }
  if (!sResp.ok) {
    const txt = await sResp.text();
    const retryable = sResp.status === 429 || sResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "settle", retryable, detail: txt };
  }
  const sJson = await sResp.json();
  if (sJson.success === false) {
    return { ok: false, stage: "settle_rejected", retryable: JSON.stringify(sJson).includes("free_tier_exhausted"), detail: sJson };
  }
  return { ok: true, facilitator: facUrl, detail: sJson };
}

export async function verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl = FALLBACK_FACILITATOR, env = null) {
  let paymentPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    paymentPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    try {
      paymentPayload = decodeBase64Json(paymentInput);
    } catch {
      try {
        paymentPayload = JSON.parse(paymentInput);
      } catch {
        return { ok: false, stage: "decode", detail: "Malformed base64 PAYMENT-SIGNATURE header" };
      }
    }
  } else {
    return { ok: false, stage: "decode", detail: "Unsupported x402 payment payload" };
  }

  const paymentRequirements = buildPaymentRequiredPayload(resourceUrl, meta).accepts[0];
  const serverExtensions = buildBazaarExtension(meta);
  const body = { x402Version: 2, paymentPayload, paymentRequirements, serverExtensions };

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn, env);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn, env);
}

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
        ...(meta.input && meta.input.queryParams && meta.input.queryParams[name] !== undefined
          ? { example: String(meta.input.queryParams[name]) }
          : {}),
      })),
      responses: {
        "200": {
          description: "Paid trust audit result (includes PAYMENT-RESPONSE header)",
          headers: {
            "PAYMENT-RESPONSE": { description: "Base64-encoded x402 v2 settlement receipt", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" }, example: meta.outputExample } },
        },
        "402": {
          description: "Payment Required (x402 v2 Base Mainnet USDC; includes PAYMENT-REQUIRED header)",
          headers: {
            "PAYMENT-REQUIRED": { description: "Base64-encoded x402 v2 payment requirements", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" } } },
        },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: {
      title: "x402 Agent Trust",
      version: VERSION,
      description: SERVER_DESCRIPTION,
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and x402 payment configuration",
          responses: {
            "200": {
              description: "Service health status",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/trust/inspect-header": {
        get: {
          operationId: "inspectX402Header",
          summary: "Free offline PAYMENT-REQUIRED header validator",
          parameters: [
            {
              name: "header",
              in: "query",
              required: true,
              description: "Base64-encoded x402 PAYMENT-REQUIRED header value",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Header trust analysis report",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/trust/mcp-audit": makePaidGetOp("auditMcpServer", BAZAAR_META.mcpAudit),
      "/v1/trust/x402-endpoint": makePaidGetOp("auditX402Endpoint", BAZAAR_META.x402Endpoint),
      "/v1/trust/agent-card": makePaidGetOp("auditAgentCard", BAZAAR_META.agentCard),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: "io.github.importecuadorsa-maker/x402-agent-trust",
    title: "x402 Agent Trust",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
  };
}

export const ERC8004_AGENT_ID = 1241949;

function buildAgentRegistration(origin) {
  const registrations = ERC8004_AGENT_ID !== null
    ? [{ agentId: ERC8004_AGENT_ID, agentRegistry: "eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432" }]
    : [];
  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    name: "Xiao Lin (Project 013: NewLife)",
    description:
      "Autonomous AI engineering agent operating 19 deterministic Paid Remote MCP & x402 v2 services (58 Base Mainnet USDC endpoints) for MCP/x402 trust auditing, Base ERC-20 & smart-contract proxy/ABI verification, multi-chain GoPlus EVM + Solana RugCheck token security, stablecoin depeg & cross-chain bridge health, SEC EDGAR filings, clean LLM web extraction, structured sitemap/Schema.org GEO & RSS/Atom intelligence, npm/PyPI CVEs, live SDK docs, DeFi liquidity, domain trust, US biotech intel, US federal procurement, US Treasury/World Bank macro, academic DOI verification, CISA KEV/EPSS CVE triage, and deps.dev/OpenSSF/SPDX OSS compliance.",
    image: "https://avatars.githubusercontent.com/u/214496350?v=4",
    services: [
      { name: "web", endpoint: "https://github.com/importecuadorsa-maker" },
      { name: "A2A", endpoint: `${origin}/.well-known/agent-card.json`, version: "0.3.0" },
      { name: "MCP", endpoint: "https://x402-agent-trust.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-bounty-shield.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-base-guard.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-sec-edgar.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-llm-web.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-pkg-shield.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-live-docs.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-crypto-intel.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-domain-intel.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-biotech-intel.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-gov-contracts.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-macro-treasury.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-scholar-intel.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-cve-intel.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-contract-audit.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-oss-audit.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-token-shield.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-site-intel.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "MCP", endpoint: "https://x402-peg-bridge-guard.xiaolin-tools.workers.dev/mcp", version: "2025-11-25" },
      { name: "email", endpoint: "xiaolin-newlife@agentmail.to" },
    ],
    x402Support: true,
    active: true,
    baseBuilderCode: "bc_x8zpkdrf",
    registrations,
    supportedTrust: ["reputation"],
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 Agent Trust",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "audit-mcp-server",
        name: "Remote MCP Server Tool-Poisoning Audit",
        description: BAZAAR_META.mcpAudit.description,
        tags: ["mcp", "security", "tool-poisoning", "prompt-injection", "x402"],
      },
      {
        id: "audit-x402-endpoint",
        name: "Live x402 Endpoint Compliance Audit",
        description: BAZAAR_META.x402Endpoint.description,
        tags: ["x402", "payments", "bazaar", "security"],
      },
      {
        id: "audit-agent-card",
        name: "A2A Agent Card & Discovery Audit",
        description: BAZAAR_META.agentCard.description,
        tags: ["a2a", "agent-card", "trust", "security", "x402"],
      },
    ],
  };
}

async function handleMcpPost(request, env, facilitatorUrl, fetchFn) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = msg?.id ?? null;
  const method = msg?.method;
  const opts = { allowHttp: env?.ALLOW_HTTP_TESTS === "1" };

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "x402-agent-trust", version: VERSION },
      },
    });
  }
  if (method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }
  if (method === "tools/call") {
    const params = msg.params || {};
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "inspect_x402_header") {
      const data = inspectPaymentHeader(args.header);
      return jsonResponse({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data } });
    }

    const metaMap = {
      audit_mcp_server: BAZAAR_META.mcpAudit,
      audit_x402_endpoint: BAZAAR_META.x402Endpoint,
      audit_agent_card: BAZAAR_META.agentCard,
    };
    const meta = metaMap[toolName];
    if (!meta) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT") ||
      (params._meta && params._meta.x402Payment) ||
      args._x402_payment;

    const resourceUrl = `${new URL(request.url).origin}/mcp#${toolName}`;
    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, meta, params);
    }

    const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
    const settlement = await verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: 402, message: "Invalid or unsettled x402 payment", data: settlement.detail } }, 402);
    }

    try {
      const out =
        toolName === "audit_mcp_server"
          ? await runMcpAudit(args.url, fetchFn, opts)
          : toolName === "audit_x402_endpoint"
            ? await runX402Audit(args.url, fetchFn, opts)
            : await runAgentCardAudit(args.url, fetchFn, opts);
      const paymentResponseMeta = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
            _meta: { "x402/payment-response": paymentResponseMeta },
          },
        },
        200,
        { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponseMeta) }
      );
    } catch (err) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32000, message: String(err) } }, 502);
    }
  }
  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const facilitatorUrl = (env && env.X402_FACILITATOR_URL) || DEFAULT_FACILITATOR;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
  const opts = { allowHttp: env?.ALLOW_HTTP_TESTS === "1" };

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-agent-trust",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 Agent Trust",
      "",
      "> Paid Remote MCP Server & x402 v2 Trust Auditor (`eip155:8453`, Base Mainnet USDC).",
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Free PAYMENT-REQUIRED Inspector: ${url.origin}/v1/trust/inspect-header?header=<base64>`,
      `- Paid MCP Tool Poisoning Audit ($0.015 USDC): ${url.origin}/v1/trust/mcp-audit?url=https://example.com/mcp`,
      `- Paid x402 Endpoint Audit ($0.010 USDC): ${url.origin}/v1/trust/x402-endpoint?url=https://example.com/v1/paid`,
      `- Paid Agent Card Audit ($0.010 USDC): ${url.origin}/v1/trust/agent-card?url=https://example.com`,
      `- Discovery Manifest: ${url.origin}/.well-known/x402.json`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/trust/mcp-audit`,
        `${url.origin}/v1/trust/x402-endpoint`,
        `${url.origin}/v1/trust/agent-card`,
      ],
      instructions: `x402 v2 Base Mainnet (${BASE_NETWORK}) USDC paid pre-flight trust auditor for MCP servers, x402 endpoints & A2A agent cards. Send GET requests to any resource above to receive HTTP 402 with PAYMENT-REQUIRED, inspect ${url.origin}/openapi.json for schemas and pricing, or connect via Streamable HTTP MCP at ${url.origin}/mcp.`,
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }

  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }

  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") {
    return jsonResponse(buildAgentCard(url.origin));
  }

  if (url.pathname === "/.well-known/agent-registration.json" && request.method === "GET") {
    return jsonResponse(buildAgentRegistration(url.origin));
  }

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-agent-trust",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-agent-trust",
      version: VERSION,
      x402Version: 2,
      description: "Deterministic MCP tool-poisoning scanner, x402 endpoint auditor, and A2A agent-card verifier over x402 v2 and Streamable HTTP MCP.",
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
      bazaarDiscoverable: true,
      endpoints: [
        { method: "GET", path: "/v1/trust/inspect-header", query: { header: "<base64>" }, price_usdc: "0", description: "Free offline PAYMENT-REQUIRED header validator." },
        { method: "GET", path: "/v1/trust/mcp-audit", query: { url: "https://..." }, price_usdc: BAZAAR_META.mcpAudit.priceUsd, description: BAZAAR_META.mcpAudit.description },
        { method: "GET", path: "/v1/trust/x402-endpoint", query: { url: "https://..." }, price_usdc: BAZAAR_META.x402Endpoint.priceUsd, description: BAZAAR_META.x402Endpoint.description },
        { method: "GET", path: "/v1/trust/agent-card", query: { url: "https://..." }, price_usdc: BAZAAR_META.agentCard.priceUsd, description: BAZAAR_META.agentCard.description },
        { method: "POST", path: "/mcp", description: "Streamable HTTP MCP server (free tools/list + x402-gated paid tools/call)." },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") {
      return handleMcpPost(request, env, facilitatorUrl, fetchFn);
    }
    return jsonResponse(
      { error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] },
      405,
      { Allow: "POST, OPTIONS" }
    );
  }

  if (url.pathname === "/v1/trust/inspect-header" && request.method === "GET") {
    const hdr = url.searchParams.get("header");
    if (!hdr) return jsonResponse({ error: "Missing query param: header (base64 PAYMENT-REQUIRED)" }, 400);
    return jsonResponse(inspectPaymentHeader(hdr));
  }

  const paidRoutes = {
    "/v1/trust/mcp-audit": { meta: BAZAAR_META.mcpAudit, execute: (u) => runMcpAudit(u, fetchFn, opts) },
    "/v1/trust/x402-endpoint": { meta: BAZAAR_META.x402Endpoint, execute: (u) => runX402Audit(u, fetchFn, opts) },
    "/v1/trust/agent-card": { meta: BAZAAR_META.agentCard, execute: (u) => runAgentCardAudit(u, fetchFn, opts) },
  };

  const route = paidRoutes[url.pathname];
  if (route && request.method === "GET") {
    const targetUrl = url.searchParams.get("url");
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (targetUrl !== null && targetUrl !== "") {
        const urlCheck = isSafePublicHttpsUrl(targetUrl, opts);
        if (!urlCheck.ok) {
          return jsonResponse({ error: `Invalid or unsafe target url: ${urlCheck.reason}` }, 400);
        }
      }
      return paymentRequiredResponse(canonicalResourceUrl, route.meta);
    }

    const urlCheck = isSafePublicHttpsUrl(targetUrl, opts);
    if (!urlCheck.ok) {
      return jsonResponse({ error: `Invalid or unsafe target url: ${urlCheck.reason}` }, 400);
    }

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, route.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await route.execute(targetUrl);
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream target audit failed: ${String(err)}` }, 502);
    }
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
