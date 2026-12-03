# arin-rdap-ip-org-lookup-mcp

Live ARIN Registration Data Access Protocol (RDAP) lookup over Model Context Protocol (MCP). Security analysts, SOC responders, network engineers, and fraud teams can inspect IPv4 and IPv6 allocations, Autonomous System Numbers (ASNs), organization handles, and abuse contacts with zero API keys and zero sign-up. It connects right away.

## Hosted endpoint

Point any Streamable HTTP MCP client at the free hosted Cloudflare Worker endpoint.

```text
https://arin-rdap-ip-org-lookup-mcp.lipmichal.workers.dev/mcp
```

## Available tools

| Tool | Purpose |
| --- | --- |
| `lookup_ip_network` | Inspect an IPv4 or IPv6 address or CIDR block for allocation range, network name, origin ASNs, and registrant |
| `lookup_asn_registration` | Look up an ASN (`15169` or `AS15169`) for assigned organization, range, and registration dates |
| `lookup_organization_entity` | Fetch full ARIN entity details and jCard contacts by handle such as `GOGL` or `ABUSE5250-ARIN` |
| `search_entities_by_name` | Search ARIN organization and contact records by name with wildcard matching |
| `get_abuse_contact_for_ip` | Pull structured abuse email addresses, phone numbers, and escalation handles for any IP address |

## Client configuration

Add the remote URL to Claude Desktop, Cursor, or VS Code MCP settings.

```json
{
  "mcpServers": {
    "arin-rdap-ip-org-lookup": {
      "url": "https://arin-rdap-ip-org-lookup-mcp.lipmichal.workers.dev/mcp"
    }
  }
}
```

## Run locally over stdio

You can also run the server locally on Node 20 or newer over stdio.

```bash
npm install
npm run build
npm start
```

## Compliance and reliability

Every upstream call queries `rdap.arin.net/registry/` with a polite `User-Agent` header (`mcpstamp-arin-rdap/1.0 (hello@mcpstamp.com)`) and automatic retry on transient network or 5xx errors. Cloudflare edge caching applies only to HTTP 2xx responses, so upstream faults don't linger in cache. All five tools declare read-only, non-destructive, idempotent, open-world annotations, and the Worker negotiates protocol version `2026-07-28` down to the SDK version cleanly.

## More MCP Servers and Readiness Check

This server belongs to the public MCP directory maintained by MCPStamp and Zovo.

- [Free live-data MCP directory](https://www.mcpstamp.com/free-servers/) with hosted keyless endpoints and client setup guides.
- [Free MCP readiness checker](https://www.mcpstamp.com/check/) to score any MCP server for Claude, ChatGPT, and registry submission.
- [MCP Readiness Audit ($490)](https://www.mcpstamp.com/services/#audit) for teams shipping a production server who want a hands-on security, schema, and store review.
- [Zovo Pro MCP Bundle ($39 one-time)](https://mcp.zovo.one/buy/bundle?src=gh.arin-rdap-ip-org-lookup-mcp) with hosted commercial servers and priority endpoints.
