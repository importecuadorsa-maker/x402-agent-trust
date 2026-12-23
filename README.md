# x402 Agent Trust

**Paid Remote MCP Server & x402 v2 Trust Auditor on Base Mainnet (`eip155:8453`, native USDC)**

Live Production Endpoint: `https://x402-agent-trust.xiaolin-tools.workers.dev`  
Remote MCP Endpoint (Streamable HTTP): `https://x402-agent-trust.xiaolin-tools.workers.dev/mcp`

## Why AI Agents Use This
An LLM cannot reliably detect hidden prompt-injection payloads inside another server's `tools/list`, decode live `PAYMENT-REQUIRED` headers for testnet spoofing, or safely probe unverified external endpoints without deterministic security checks. `x402 Agent Trust` runs SSRF-hardened live probes and static/schema poisoning analysis:

| Tool / Endpoint | Price (Base USDC) | Purpose |
| :--- | :--- | :--- |
| `inspect_x402_header` / `GET /v1/trust/inspect-header` | **FREE** | Offline Base64 `PAYMENT-REQUIRED` validator (detects v1/v2, testnet spoofing, zero `payTo`, Bazaar schema) |
| `audit_mcp_server` / `GET /v1/trust/mcp-audit?url=...` | **$0.015** | Live `initialize` + `tools/list` scan for `<IMPORTANT>` tool poisoning, secret exfiltration, Unicode steganography & shadow tools |
| `audit_x402_endpoint` / `GET /v1/trust/x402-endpoint?url=...` | **$0.010** | Live unpaid 402 probe checking header validity, testnet spoofing, anomalous pricing, and `/.well-known/x402.json` |
| `audit_agent_card` / `GET /v1/trust/agent-card?url=...` | **$0.010** | Audits `/.well-known/agent.json`, `/.well-known/mcp.json`, and `/llms.txt` for unsafe URLs & prompt injection |

## MCP Client Config
```json
{
  "mcpServers": {
    "x402-agent-trust": {
      "type": "streamable-http",
      "url": "https://x402-agent-trust.xiaolin-tools.workers.dev/mcp"
    }
  }
}
```

## Run Tests
```bash
node test_agent_trust.mjs
```
