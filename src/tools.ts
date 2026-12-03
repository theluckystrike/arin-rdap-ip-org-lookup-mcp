// Tool registry shared by the stdio and Cloudflare Worker entries.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  getAbuseContactForIp,
  InputError,
  lookupAsnRegistration,
  lookupIpNetwork,
  lookupOrganizationEntity,
  REPO,
  searchEntitiesByName,
} from './core.js';
import type { FetchText } from './types.js';

export const VERSION = '1.0.0';

export const META = {
  alias: 'arin-rdap-ip-org-lookup',
  metaDescription:
    'Live ARIN RDAP lookups for IPv4/IPv6 allocations, ASN registrations, organization entities, and abuse contacts over MCP.',
  intro:
    'Live ARIN RDAP registry lookup for IPv4/IPv6 network ranges, Autonomous System Numbers (ASNs), organization handles, and incident-response abuse contacts.',
};

export const TOOL_INFO = [
  {
    name: 'lookup_ip_network',
    blurb: 'Look up an IPv4/IPv6 address or CIDR block in ARIN RDAP for network name, allocation range, origin ASNs, and registrant.',
  },
  {
    name: 'lookup_asn_registration',
    blurb: 'Look up an Autonomous System Number (ASN) in ARIN RDAP for assigned organization, range, and registration dates.',
  },
  {
    name: 'lookup_organization_entity',
    blurb: 'Look up a specific ARIN organization or point-of-contact handle (such as GOGL or ABUSE5250-ARIN).',
  },
  {
    name: 'search_entities_by_name',
    blurb: 'Search ARIN RDAP entities and organizations by full name with wildcard matching.',
  },
  {
    name: 'get_abuse_contact_for_ip',
    blurb: 'Extract structured abuse emails, phone numbers, and escalation handles for any IP address from ARIN RDAP.',
  },
];

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

function ok(data: Record<string, unknown> & { summary: string }) {
  return {
    content: [{ type: 'text' as const, text: `${data.summary}\n\n${JSON.stringify(data, null, 2)}` }],
    structuredContent: data,
  };
}

function fail(e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  return {
    isError: true,
    content: [{ type: 'text' as const, text: `${e instanceof InputError ? 'Error' : 'Upstream ARIN RDAP API error'}: ${msg}` }],
  };
}

const wrap = <A>(fn: (a: A) => Promise<Record<string, unknown> & { summary: string }>) => async (a: A) => {
  try {
    return ok(await fn(a));
  } catch (e) {
    return fail(e);
  }
};

export function createServer(fetchText: FetchText): McpServer {
  const server = new McpServer({ name: REPO, version: VERSION });

  server.registerTool(
    'lookup_ip_network',
    {
      title: 'Look up IP network in ARIN RDAP',
      description:
        'Query ARIN RDAP for an IPv4 or IPv6 address or CIDR prefix to inspect network ownership, CIDR blocks, origin ASNs, and registrant entities.',
      inputSchema: {
        ip: z.string().min(3).describe('IPv4 or IPv6 address or CIDR block (e.g. "8.8.8.8" or "2001:4860:4860::8888").'),
      },
      annotations: { title: 'Look up IP network in ARIN RDAP', ...RO },
    },
    wrap((a: any) => lookupIpNetwork(fetchText, a))
  );

  server.registerTool(
    'lookup_asn_registration',
    {
      title: 'Look up ASN registration in ARIN RDAP',
      description:
        'Query ARIN RDAP for an Autonomous System Number (ASN) to see the assigned organization, ASN range, status, and contact handles.',
      inputSchema: {
        asn: z.union([z.string(), z.number()]).describe('ASN number with or without AS prefix (e.g. "15169" or "AS15169").'),
      },
      annotations: { title: 'Look up ASN registration in ARIN RDAP', ...RO },
    },
    wrap((a: any) => lookupAsnRegistration(fetchText, a))
  );

  server.registerTool(
    'lookup_organization_entity',
    {
      title: 'Look up ARIN organization entity',
      description:
        'Fetch full ARIN RDAP entity registration details, jCard contacts, and related handles by ARIN handle.',
      inputSchema: {
        handle: z.string().min(2).describe('ARIN entity handle (e.g. "GOGL", "ABUSE5250-ARIN").'),
      },
      annotations: { title: 'Look up ARIN organization entity', ...RO },
    },
    wrap((a: any) => lookupOrganizationEntity(fetchText, a))
  );

  server.registerTool(
    'search_entities_by_name',
    {
      title: 'Search ARIN entities by name',
      description:
        'Search ARIN RDAP organizations and contact entities by formatted name (supports trailing * wildcard).',
      inputSchema: {
        name: z.string().min(2).describe('Organization or entity name (e.g. "Google*" or "Cloudflare").'),
        limit: z.number().int().min(1).max(50).optional().describe('Max entities to return (default 15, max 50).'),
      },
      annotations: { title: 'Search ARIN entities by name', ...RO },
    },
    wrap((a: any) => searchEntitiesByName(fetchText, a))
  );

  server.registerTool(
    'get_abuse_contact_for_ip',
    {
      title: 'Get abuse contact for IP address',
      description:
        'Extract structured abuse email addresses, phone numbers, and escalation contacts for an IPv4 or IPv6 address from ARIN RDAP.',
      inputSchema: {
        ip: z.string().min(3).describe('IPv4 or IPv6 address to investigate (e.g. "8.8.8.8").'),
      },
      annotations: { title: 'Get abuse contact for IP address', ...RO },
    },
    wrap((a: any) => getAbuseContactForIp(fetchText, a))
  );

  return server;
}
