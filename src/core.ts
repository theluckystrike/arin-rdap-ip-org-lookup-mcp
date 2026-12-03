// Pure domain logic for ARIN RDAP Registry API (rdap.arin.net/registry/).
import type { FetchText } from './types.js';

export const REPO = 'arin-rdap-ip-org-lookup-mcp';
export const BUNDLE_URL = `https://mcp.zovo.one/buy/bundle?src=gh.${REPO}`;
export const CHECK_URL = 'https://www.mcpstamp.com/check/';
export const SERVICES_URL = 'https://www.mcpstamp.com/services/#audit';
export const FREE_SERVERS_URL = 'https://www.mcpstamp.com/free-servers/';

export const RDAP_BASE = 'https://rdap.arin.net/registry';

export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputError';
  }
}

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapCidr {
  v4prefix?: string;
  v6prefix?: string;
  length?: number;
}

interface RdapLink {
  href?: string;
  rel?: string;
  type?: string;
}

interface RdapEntity {
  handle?: string;
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
  events?: RdapEvent[];
  entities?: RdapEntity[];
  links?: RdapLink[];
  status?: string[];
}

interface RdapIpResponse {
  handle?: string;
  name?: string;
  type?: string;
  ipVersion?: string;
  startAddress?: string;
  endAddress?: string;
  parentHandle?: string;
  country?: string;
  status?: string[];
  cidr0_cidrs?: RdapCidr[];
  arin_originas0_originautnums?: number[];
  events?: RdapEvent[];
  entities?: RdapEntity[];
  port43?: string;
}

interface RdapAutnumResponse {
  handle?: string;
  name?: string;
  startAutnum?: number;
  endAutnum?: number;
  type?: string;
  country?: string;
  status?: string[];
  events?: RdapEvent[];
  entities?: RdapEntity[];
  port43?: string;
}

interface RdapEntitySearchResponse {
  entitySearchResults?: RdapEntity[];
}

export interface ParsedVcard {
  fn: string | null;
  kind: string | null;
  emails: string[];
  phones: string[];
  address: string | null;
}

export interface NormalizedEntity {
  handle: string;
  roles: string[];
  name: string | null;
  kind: string | null;
  emails: string[];
  phones: string[];
  address: string | null;
  registered: string | null;
  last_changed: string | null;
}

export function parseVcard(vcardArray?: RdapEntity['vcardArray']): ParsedVcard {
  const out: ParsedVcard = { fn: null, kind: null, emails: [], phones: [], address: null };
  if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) return out;
  for (const prop of vcardArray[1]) {
    if (!Array.isArray(prop) || prop.length < 4) continue;
    const key = String(prop[0]).toLowerCase();
    const params = (prop[1] && typeof prop[1] === 'object' ? prop[1] : {}) as Record<string, unknown>;
    const val = prop[3];
    if (key === 'fn' && typeof val === 'string') {
      out.fn = val.trim();
    } else if (key === 'kind' && typeof val === 'string') {
      out.kind = val.trim();
    } else if (key === 'email' && typeof val === 'string') {
      if (!out.emails.includes(val.trim())) out.emails.push(val.trim());
    } else if (key === 'tel' && typeof val === 'string') {
      const cleaned = val.trim();
      if (cleaned && !out.phones.includes(cleaned)) out.phones.push(cleaned);
    } else if (key === 'adr') {
      const label = typeof params.label === 'string' ? params.label.replace(/\s*\n\s*/g, ', ').trim() : null;
      if (label) {
        out.address = label;
      } else if (Array.isArray(val)) {
        const joined = val.map((x) => String(x ?? '').trim()).filter(Boolean).join(', ');
        if (joined) out.address = joined;
      }
    }
  }
  return out;
}

function getEventDate(events: RdapEvent[] | undefined, action: string): string | null {
  if (!Array.isArray(events)) return null;
  const hit = events.find((e) => e.eventAction?.toLowerCase() === action.toLowerCase());
  return hit?.eventDate ?? null;
}

function normalizeEntity(e: RdapEntity): NormalizedEntity {
  const v = parseVcard(e.vcardArray);
  return {
    handle: e.handle ?? '',
    roles: Array.isArray(e.roles) ? e.roles : [],
    name: v.fn,
    kind: v.kind,
    emails: v.emails,
    phones: v.phones,
    address: v.address,
    registered: getEventDate(e.events, 'registration'),
    last_changed: getEventDate(e.events, 'last changed'),
  };
}

function flattenEntities(entities: RdapEntity[] | undefined, acc: NormalizedEntity[] = []): NormalizedEntity[] {
  if (!Array.isArray(entities)) return acc;
  for (const e of entities) {
    acc.push(normalizeEntity(e));
    if (Array.isArray(e.entities) && e.entities.length > 0) {
      flattenEntities(e.entities, acc);
    }
  }
  return acc;
}

function validateIpOrCidr(raw: string): string {
  const ip = raw.trim();
  if (!ip) throw new InputError('ip must not be empty.');
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/;
  const ipv6 = /^[0-9a-fA-F:]+(?:\/\d{1,3})?$/;
  if (!ipv4.test(ip) && !(ip.includes(':') && ipv6.test(ip))) {
    throw new InputError(`Invalid IPv4/IPv6 address or CIDR "${raw}".`);
  }
  return ip;
}

function validateAsn(raw: string | number): number {
  const cleaned = String(raw).trim().replace(/^AS/i, '');
  if (!/^\d+$/.test(cleaned)) {
    throw new InputError(`Invalid ASN "${raw}". Provide a positive integer such as 15169 or AS15169.`);
  }
  const num = Number(cleaned);
  if (!Number.isSafeInteger(num) || num < 1 || num > 4294967295) {
    throw new InputError(`ASN ${num} is out of valid 32-bit ASN range.`);
  }
  return num;
}

function formatCidrs(cidrs: RdapCidr[] | undefined): string[] {
  if (!Array.isArray(cidrs)) return [];
  return cidrs
    .map((c) => {
      const prefix = c.v4prefix ?? c.v6prefix;
      return prefix && c.length !== undefined ? `${prefix}/${c.length}` : null;
    })
    .filter((x): x is string => Boolean(x));
}

export async function lookupIpNetwork(fetchText: FetchText, args: { ip: string }) {
  const ip = validateIpOrCidr(args.ip);
  const url = `${RDAP_BASE}/ip/${encodeURI(ip)}`;
  const raw = JSON.parse(await fetchText(url, { cacheTtl: 3600 })) as RdapIpResponse;
  const cidrs = formatCidrs(raw.cidr0_cidrs);
  const entities = flattenEntities(raw.entities);
  const registrant = entities.find((e) => e.roles.includes('registrant')) ?? entities[0] ?? null;
  return {
    summary: `ARIN RDAP IP ${ip}: ${raw.name ?? raw.handle ?? 'Unknown'} (${cidrs.join(', ') || `${raw.startAddress ?? ''} - ${raw.endAddress ?? ''}`})${registrant?.name ? `, registrant ${registrant.name}` : ''}.`,
    query_ip: ip,
    handle: raw.handle ?? null,
    name: raw.name ?? null,
    type: raw.type ?? null,
    ip_version: raw.ipVersion ?? null,
    start_address: raw.startAddress ?? null,
    end_address: raw.endAddress ?? null,
    cidrs,
    origin_asns: raw.arin_originas0_originautnums ?? [],
    parent_handle: raw.parentHandle ?? null,
    country: raw.country ?? null,
    status: raw.status ?? [],
    registered: getEventDate(raw.events, 'registration'),
    last_changed: getEventDate(raw.events, 'last changed'),
    registrant,
    entities,
    source_url: url,
  };
}

export async function lookupAsnRegistration(fetchText: FetchText, args: { asn: string | number }) {
  const asn = validateAsn(args.asn);
  const url = `${RDAP_BASE}/autnum/${asn}`;
  const raw = JSON.parse(await fetchText(url, { cacheTtl: 3600 })) as RdapAutnumResponse;
  const entities = flattenEntities(raw.entities);
  const registrant = entities.find((e) => e.roles.includes('registrant')) ?? entities[0] ?? null;
  return {
    summary: `ARIN RDAP AS${asn}: ${raw.name ?? raw.handle ?? 'Unknown'} (range ${raw.startAutnum ?? asn}-${raw.endAutnum ?? asn})${registrant?.name ? `, organization ${registrant.name}` : ''}.`,
    asn,
    handle: raw.handle ?? null,
    name: raw.name ?? null,
    start_autnum: raw.startAutnum ?? null,
    end_autnum: raw.endAutnum ?? null,
    type: raw.type ?? null,
    country: raw.country ?? null,
    status: raw.status ?? [],
    registered: getEventDate(raw.events, 'registration'),
    last_changed: getEventDate(raw.events, 'last changed'),
    registrant,
    entities,
    source_url: url,
  };
}

export async function lookupOrganizationEntity(fetchText: FetchText, args: { handle: string }) {
  const handle = args.handle.trim();
  if (!/^[A-Za-z0-9._-]{2,64}$/.test(handle)) {
    throw new InputError(`Invalid ARIN entity handle "${args.handle}". Example: GOGL or ABUSE5250-ARIN.`);
  }
  const url = `${RDAP_BASE}/entity/${encodeURIComponent(handle)}`;
  const raw = JSON.parse(await fetchText(url, { cacheTtl: 3600 })) as RdapEntity;
  const primary = normalizeEntity(raw);
  const related = flattenEntities(raw.entities);
  return {
    summary: `ARIN RDAP entity ${primary.handle || handle}: ${primary.name ?? 'Unnamed'} (${primary.kind ?? 'entity'})${primary.emails.length ? `, email ${primary.emails[0]}` : ''}.`,
    entity: primary,
    related_entities: related,
    source_url: url,
  };
}

export async function searchEntitiesByName(fetchText: FetchText, args: { name: string; limit?: number }) {
  const name = args.name.trim();
  if (name.length < 2) {
    throw new InputError('name must be at least 2 characters (wildcards like "Google*" are supported).');
  }
  const limit = Math.min(Math.max(1, args.limit ?? 15), 50);
  const queryName = name.includes('*') ? name : `${name}*`;
  const url = `${RDAP_BASE}/entities?fn=${encodeURIComponent(queryName)}`;
  const raw = JSON.parse(await fetchText(url, { cacheTtl: 1800 })) as RdapEntitySearchResponse;
  const all = (raw.entitySearchResults ?? []).map(normalizeEntity);
  const entities = all.slice(0, limit);
  return {
    summary: `Found ${all.length} ARIN RDAP entity match(es) for "${queryName}" (returning ${entities.length}).`,
    query: queryName,
    total_matches: all.length,
    returned: entities.length,
    entities,
    source_url: url,
  };
}

export async function getAbuseContactForIp(fetchText: FetchText, args: { ip: string }) {
  const ip = validateIpOrCidr(args.ip);
  const url = `${RDAP_BASE}/ip/${encodeURI(ip)}`;
  const raw = JSON.parse(await fetchText(url, { cacheTtl: 3600 })) as RdapIpResponse;
  const entities = flattenEntities(raw.entities);
  const abuseContacts = entities.filter((e) => e.roles.some((r) => r.toLowerCase() === 'abuse'));
  const fallbackContacts = abuseContacts.length
    ? []
    : entities.filter((e) => e.roles.some((r) => ['noc', 'technical', 'administrative'].includes(r.toLowerCase())));
  const primaryList = abuseContacts.length ? abuseContacts : fallbackContacts;
  const emails = Array.from(new Set(primaryList.flatMap((c) => c.emails)));
  const phones = Array.from(new Set(primaryList.flatMap((c) => c.phones)));
  const registrant = entities.find((e) => e.roles.includes('registrant')) ?? null;
  return {
    summary: emails.length
      ? `Abuse contact for ${ip} (${raw.name ?? raw.handle ?? 'network'}): ${emails.join(', ')}.`
      : `No direct abuse email found in ARIN RDAP for ${ip} (${raw.name ?? raw.handle ?? 'network'}).`,
    query_ip: ip,
    network_name: raw.name ?? null,
    network_handle: raw.handle ?? null,
    cidrs: formatCidrs(raw.cidr0_cidrs),
    registrant_name: registrant?.name ?? null,
    abuse_emails: emails,
    abuse_phones: phones,
    abuse_entities: abuseContacts,
    fallback_contacts: fallbackContacts,
    source_url: url,
  };
}
