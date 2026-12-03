import { describe, expect, it } from 'vitest';
import {
  getAbuseContactForIp,
  InputError,
  lookupAsnRegistration,
  lookupIpNetwork,
  lookupOrganizationEntity,
  parseVcard,
  searchEntitiesByName,
} from '../src/core.js';
import { normalizeProtocolVersion } from '../src/worker.js';
import { TOOL_INFO } from '../src/tools.js';
import type { FetchText } from '../src/types.js';

const IP_JSON = JSON.stringify({
  handle: 'NET-8-8-8-0-2',
  name: 'GOGL',
  type: 'DIRECT ALLOCATION',
  ipVersion: 'v4',
  startAddress: '8.8.8.0',
  endAddress: '8.8.8.255',
  country: 'US',
  status: ['active'],
  cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }],
  arin_originas0_originautnums: [15169],
  events: [
    { eventAction: 'registration', eventDate: '2023-12-28T00:00:00Z' },
    { eventAction: 'last changed', eventDate: '2024-01-10T00:00:00Z' },
  ],
  entities: [
    {
      handle: 'GOGL',
      roles: ['registrant'],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['fn', {}, 'text', 'Google LLC'],
          ['kind', {}, 'text', 'org'],
          ['adr', { label: '1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States' }, 'text', ['', '', '', '', '', '', '']],
        ],
      ],
      entities: [
        {
          handle: 'ABUSE5250-ARIN',
          roles: ['abuse'],
          vcardArray: [
            'vcard',
            [
              ['fn', {}, 'text', 'Abuse'],
              ['email', {}, 'text', 'network-abuse@google.com'],
              ['tel', { type: ['work', 'voice'] }, 'text', '+1-650-253-0000'],
            ],
          ],
        },
      ],
    },
  ],
});

const ASN_JSON = JSON.stringify({
  handle: 'AS15169',
  name: 'GOOGLE',
  startAutnum: 15169,
  endAutnum: 15169,
  country: 'US',
  status: ['active'],
  entities: [
    {
      handle: 'GOGL',
      roles: ['registrant'],
      vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]],
    },
  ],
});

const ENTITY_JSON = JSON.stringify({
  handle: 'GOGL',
  roles: ['registrant'],
  vcardArray: [
    'vcard',
    [
      ['fn', {}, 'text', 'Google LLC'],
      ['kind', {}, 'text', 'org'],
      ['email', {}, 'text', 'arin-contact@google.com'],
    ],
  ],
});

const SEARCH_JSON = JSON.stringify({
  entitySearchResults: [
    {
      handle: 'GOGL',
      roles: ['registrant'],
      vcardArray: ['vcard', [['fn', {}, 'text', 'Google LLC']]],
    },
    {
      handle: 'GOGL-2',
      roles: ['registrant'],
      vcardArray: ['vcard', [['fn', {}, 'text', 'Google Fiber Inc.']]],
    },
  ],
});

const mockFetch: FetchText = async (url) => {
  if (url.includes('/ip/')) return IP_JSON;
  if (url.includes('/autnum/')) return ASN_JSON;
  if (url.includes('/entity/')) return ENTITY_JSON;
  if (url.includes('/entities?fn=')) return SEARCH_JSON;
  throw new Error(`Unexpected URL: ${url}`);
};

describe('arin-rdap-ip-org-lookup-mcp', () => {
  it('registers all 5 expected tools', () => {
    expect(TOOL_INFO.map((t) => t.name)).toEqual([
      'lookup_ip_network',
      'lookup_asn_registration',
      'lookup_organization_entity',
      'search_entities_by_name',
      'get_abuse_contact_for_ip',
    ]);
  });

  it('lookupIpNetwork returns CIDR, origin ASNs, and registrant', async () => {
    const res = await lookupIpNetwork(mockFetch, { ip: '8.8.8.8' });
    expect(res.cidrs).toEqual(['8.8.8.0/24']);
    expect(res.origin_asns).toEqual([15169]);
    expect(res.registrant?.name).toBe('Google LLC');
  });

  it('lookupIpNetwork rejects malformed IP', async () => {
    await expect(lookupIpNetwork(mockFetch, { ip: 'not-an-ip' })).rejects.toThrow(InputError);
  });

  it('lookupAsnRegistration normalizes AS prefix', async () => {
    const res = await lookupAsnRegistration(mockFetch, { asn: 'AS15169' });
    expect(res.asn).toBe(15169);
    expect(res.name).toBe('GOOGLE');
    expect(res.registrant?.name).toBe('Google LLC');
  });

  it('lookupAsnRegistration rejects invalid ASN', async () => {
    await expect(lookupAsnRegistration(mockFetch, { asn: 'AS-BAD' })).rejects.toThrow(InputError);
  });

  it('lookupOrganizationEntity parses entity handle and email', async () => {
    const res = await lookupOrganizationEntity(mockFetch, { handle: 'GOGL' });
    expect(res.entity.handle).toBe('GOGL');
    expect(res.entity.emails).toEqual(['arin-contact@google.com']);
  });

  it('lookupOrganizationEntity rejects invalid handle characters', async () => {
    await expect(lookupOrganizationEntity(mockFetch, { handle: 'bad handle!' })).rejects.toThrow(InputError);
  });

  it('searchEntitiesByName appends wildcard and respects limit', async () => {
    const res = await searchEntitiesByName(mockFetch, { name: 'Google', limit: 1 });
    expect(res.query).toBe('Google*');
    expect(res.total_matches).toBe(2);
    expect(res.returned).toBe(1);
  });

  it('getAbuseContactForIp extracts nested abuse email and phone', async () => {
    const res = await getAbuseContactForIp(mockFetch, { ip: '8.8.8.8' });
    expect(res.abuse_emails).toEqual(['network-abuse@google.com']);
    expect(res.abuse_phones).toEqual(['+1-650-253-0000']);
  });

  it('parseVcard extracts label address cleanly', () => {
    const parsed = parseVcard([
      'vcard',
      [['adr', { label: '1600 Amphitheatre\nMountain View' }, 'text', []]],
    ]);
    expect(parsed.address).toBe('1600 Amphitheatre, Mountain View');
  });

  it('normalizeProtocolVersion clamps 2026-07-28 to SDK version', () => {
    const req = new Request('https://example.com/mcp', {
      method: 'POST',
      headers: { 'mcp-protocol-version': '2026-07-28' },
    });
    const norm = normalizeProtocolVersion(req);
    expect(norm.headers.get('mcp-protocol-version')).not.toBe('2026-07-28');
  });
});
