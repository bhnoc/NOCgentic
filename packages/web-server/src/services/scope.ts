// In-scope address plan for THIS show, mirroring agents/shared/ipscope.py.
//
// "Restricted" is the complement of the allowlist: any internal address (RFC1918, loopback,
// link-local, CGNAT) that is not inside SCOPE_CIDRS. It replaces a hand-kept list of USA
// third octets, so a show needs one list and an address nobody thought of is restricted
// rather than open. Public addresses are never restricted.
//
// This is the second layer: the agents already redact out-of-scope addresses before the
// alert feed reaches here. It covers the common internal ranges; ipscope.py is stricter
// (it also treats documentation and other reserved blocks as non-public).

export const OUT_OF_SCOPE_PLACEHOLDER = '[OUT-OF-SCOPE-IP]';

// Built-in plan (USA 2026), used when SCOPE_CIDRS is unset. Keep in step with ipscope.py.
const DEFAULT_CIDRS: string[] = [
  '10.220.30.0/25',
  ...Array.from({ length: 42 }, (_, i) => `10.220.${31 + i}.0/24`),
  ...Array.from({ length: 74 }, (_, i) => `10.220.${74 + i}.0/24`),
  '192.168.128.0/18',
];

// Internal ranges that are never public.
const INTERNAL_CIDRS = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '100.64.0.0/10',
];

type Net = { base: number; mask: number };

function ipToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return null;
  const o = m.slice(1).map((x) => parseInt(x, 10));
  if (o.some((n) => n > 255)) return null;
  return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
}

export function parseCidr(cidr: string): Net {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(cidr.trim());
  const base = m ? ipToInt(m[1]) : null;
  const bits = m ? parseInt(m[2], 10) : NaN;
  if (base === null || !(bits >= 0 && bits <= 32)) {
    throw new Error(`SCOPE_CIDRS has an invalid entry ${JSON.stringify(cidr)}`);
  }
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  // Strict, like ipscope.py: a host-bit-set entry is a typo, not a request.
  if ((base & mask) >>> 0 !== base) {
    throw new Error(`SCOPE_CIDRS entry ${JSON.stringify(cidr)} has host bits set`);
  }
  return { base, mask };
}

/** Fails LOUDLY: a scope list is a security control, so a typo must not fall back quietly. */
export function parseScope(raw: string | undefined): Net[] {
  const tokens = (raw ?? '').split(/[,\s]+/).filter(Boolean);
  if (raw !== undefined && raw.trim() !== '' && tokens.length === 0) {
    throw new Error('SCOPE_CIDRS is set but contains no networks');
  }
  return (tokens.length ? tokens : DEFAULT_CIDRS).map(parseCidr);
}

const internal = INTERNAL_CIDRS.map(parseCidr);
let inScope: Net[] = parseScope(process.env.SCOPE_CIDRS);
let scopeSource: string[] | null = process.env.SCOPE_CIDRS?.trim()
  ? process.env.SCOPE_CIDRS.split(/[,\s]+/).filter(Boolean)
  : null;

const contains = (nets: Net[], n: number) => nets.some((x) => ((n & x.mask) >>> 0) === x.base);

/** True if this is an internal address that is not one of this show's in-scope ranges. */
export function isRestricted(ip: string | null | undefined): boolean {
  if (!ip) return false;
  const n = ipToInt(ip);
  if (n === null || n === 0) return false;
  if (contains(inScope, n)) return false;
  return contains(internal, n);
}

/** The list the browser needs, or null when the built-in plan applies. */
export function scopeCidrsForClient(): string[] | null {
  return scopeSource;
}

/** Replace every restricted IPv4 literal in free text with the placeholder. */
export function redactRestricted(text: string): string {
  return text.replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, (ip) =>
    isRestricted(ip) ? OUT_OF_SCOPE_PLACEHOLDER : ip,
  );
}

/** Test hook: swap the active plan, returns a restore function. */
export function __setScopeForTest(cidrs: string[] | null): () => void {
  const prev = { inScope, scopeSource };
  inScope = parseScope(cidrs ? cidrs.join(',') : undefined);
  scopeSource = cidrs;
  return () => {
    inScope = prev.inScope;
    scopeSource = prev.scopeSource;
  };
}
