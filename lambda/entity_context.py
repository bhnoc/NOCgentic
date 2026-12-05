"""One row per host per day: everything known about an entity, pre-joined.

`uid_lookup` answers "what did this session do". This answers "what IS this host",
so an analyst pivoting off a session gets identity, accounts, exposure and risk in
a single join instead of six.

The pivot it enables:

    uid -> uid_lookup -> orig_h -> entity_context

That second hop exists because the `known_*` inventory tables do NOT carry the
session `uid`. They carry a `kuid`, which appears in no session log and is per
observation rather than per host (one host had 3 kuids across 4 rows), so
`host_ip` is the only real join key.

AGGREGATE FIRST, NEVER JOIN RAW. Measured on live data: `alerts` has up to 11,054
rows for a single host and `known_services` up to 4,433, so a naive
alerts x services LEFT JOIN produced 11,281,985 rows for ONE host. Every source
here collapses to one row per host before anything is joined.
"""

from __future__ import annotations

import re

import tool_taxonomy

# Alert-name prefixes that are informational telemetry, not detections. The live
# feed already excludes these (agents/athena-hunter/main.py::alerts_recent), and
# the counts here must agree with what the analyst sees in the sidebar. Without
# this, DNS resolvers dominate: 10.220.199.121 alone logs 11,032 alerts, all of
# them "ET INFO Observed DNS Query".
_NOISE_PREFIXES: tuple[str, ...] = ("ET INFO", "ETPRO INFO")

# How many distinct values to carry in the top-N summary columns. Enough to be
# useful in an answer, small enough that a busy host does not blow up the row.
_TOP_N = 6

def _dom(*domains: str) -> str:
    """Match a registrable domain at a label boundary, never as a bare substring.

    MEASURED TRAPS, all from one sweep of dt=2026-08-01: 'cros' matched
    "Microsoft-CryptoAPI", 'cato' matched lcdn-locator.apple.com (950 IPs), 'eset'
    matched sync.resetdigital.co (78) and bare 'okta' matched
    okta-featureflag-edge.azureedge.net (13), which is Azure, not Okta. On 08-02,
    '%crowdstrike%' matched crowdstrikeinc.demdex.net -- Adobe ad tracking.

    tool_taxonomy._domain_pred is the same rule for the ai_tools/security_tools
    tables; this one stays because it emits the bare `sni` column name that _ORG_SNI's
    predicates are written against, rather than a caller-supplied expression.
    """
    return "(" + " OR ".join(
        f"sni = '{d}' OR sni LIKE '%.{d}'" for d in domains
    ) + ")"


# SNI families for org attribution, as (kind, tenant-naming?, SQL predicate).
# Measured on dt=2026-08-01, in-scope only: okta+o365 alone reached 806 hosts.
# Broadening to these families reaches ~1,206 (jamf 583, webex 580, slack 496,
# o365 491, gworkspace 268, intune 246, zoom 195, duo 117, auth0 89, okta 80,
# zscaler 67, edr 52, palo_sase 51, atlassian 49, kandji 36, the rest <25).
#
# `naming` is the half that matters for attribution: a tenant label in an SSO or
# collaboration hostname IS the employer's name, whereas an EDR/MDM/SASE endpoint
# says someone's IT owns the box without naming the company, so it corroborates.
_ORG_SNI: tuple[tuple[str, bool, str], ...] = (
    # FIRST, because this is a first-match CASE and `autodiscover` is a PREFIX rule
    # while every other arm is a suffix rule -- the two overlap. When this sat last,
    # autodiscover.acme.onmicrosoft.com matched `entra` (index 2) and its
    # _TENANT_OVERRIDE never fired, so the tenant read 'autodiscover' -> denylisted ->
    # NULL, losing the one shape that names the employer outright. Real Azure AD SNIs
    # of the same family (lyncdiscover./enterpriseregistration.<corp>.onmicrosoft.com)
    # still fall through to entra and are handled by the label-1 rule.
    ("autodiscover", True, "sni LIKE 'autodiscover.%'"),
    ("okta", True, "(sni LIKE '%.okta.com' OR sni LIKE '%.oktapreview.com'"
                   " OR sni LIKE '%.okta-emea.com')"),
    ("o365", True, "sni LIKE '%.sharepoint.com'"),
    ("entra", True, "sni LIKE '%.onmicrosoft.com'"),
    ("ping", True, "(sni LIKE '%.pingone.com' OR sni LIKE '%.pingidentity.com')"),
    ("onelogin", True, "sni LIKE '%.onelogin.com'"),
    ("auth0", True, "sni LIKE '%.auth0.com'"),
    ("jumpcloud", True, "sni LIKE '%.jumpcloud.com'"),
    ("slack", True, "sni LIKE '%.slack.com'"),
    ("zoom", True, "(sni LIKE '%.zoom.us' OR sni LIKE '%.zoomgov.com')"),
    ("atlassian", True, "sni LIKE '%.atlassian.net'"),
    ("duo", False, "sni LIKE '%.duosecurity.com'"),
    ("jamf", False, "(sni LIKE '%.jamfcloud.com' OR sni LIKE '%.jamf.com')"),
    ("kandji", False, "sni LIKE '%.kandji.io'"),
    ("intune", False, "(sni LIKE '%.manage.microsoft.com' OR sni LIKE '%intune%')"),
    ("workspaceone", False, "(sni LIKE '%.awmdm.com' OR sni LIKE '%workspaceone%')"),
    ("netskope", False, "(sni LIKE '%.goskope.com' OR sni LIKE '%netskope%')"),
    ("zscaler", False, "(sni LIKE '%zscaler%' OR sni LIKE '%.zscloud.net')"),
    ("cloudflare_zt", False, "sni LIKE '%.cloudflareaccess.com'"),
    ("palo_sase", False, "(sni LIKE '%.prismaaccess.com' OR sni LIKE '%gpcloudservice%')"),
    # Telemetry domains, boundary-anchored. A bare '%crowdstrike%' matched
    # crowdstrikeinc.demdex.net (Adobe ad tracking) and www./go./ir.crowdstrike.com
    # (booth browsing) on dt=2026-08-02 -- none of which say anyone's IT owns the box,
    # yet each added a distinct `kind` that can lift org_confidence medium -> high.
    ("edr", False, _dom("cloudsink.net", "conferdeploy.net", "carbonblack.io",
                        "sentinelone.net")),
    ("webex", False, "sni LIKE '%webex%'"),
    # 268 hosts but only 6 distinct SNIs, so this is one shared Google endpoint that
    # every Workspace tenant hits. It corroborates managed-ness and names no company.
    ("gworkspace", False, "(sni LIKE '%.google.com' AND sni LIKE '%workspace%')"),
)

# The tenant is label 1 of the SNI in every family except autodiscover. Verified
# against the real distinct shapes rather than assumed:
# <t>.gr.global.aa-rt.sharepoint.com (316 hosts), <t>.enterprise.slack.com (119),
# <t>.telemetry.zoom.us (68), <t>.sso.duosecurity.com (55), <t>.web-api.kandji.io
# (27), <t>.jra.services.jamfcloud.com (6).
_TENANT = "SPLIT_PART(sni, '.', 1)"

# autodiscover.<corp>.tld puts the employer in label 2, and the registrable domain is
# a better employer string than a bare label.
_TENANT_OVERRIDE: dict[str, str] = {
    "autodiscover": "REGEXP_EXTRACT(sni, '^autodiscover\\.(.+)$', 1)",
}

# Label 1 is only a company name when it is not one of these. Measured: without
# this denylist, 3 of slack's label-1 values, 4 of zoom's and 2 of okta's are
# infrastructure words, and duo's shapes are dominated by 'sso'/'login' — org_name
# would read "login" or "www" for hundreds of hosts.
_INFRA_LABELS: tuple[str, ...] = (
    "login", "signin", "sign-in", "sso", "www", "auth", "oauth", "id", "idp",
    "identity", "portal", "mail", "outlook", "vpn", "autodiscover", "api", "app",
    "apps", "my", "secure", "account", "accounts", "files", "teams", "admin",
    "cdn", "static", "connect", "gateway", "remote", "web", "service", "services",
    "client", "clients", "device", "devices", "enroll", "enrollment", "mdm", "ds",
    "dl", "ota", "tenant", "default", "test", "dev", "prod", "stage", "staging",
    "global", "edge", "proxy", "gw", "ns1", "ns2", "host", "server", "cloud",
    "telemetry", "asynccomm", "endpointhealth", "devicemanagement", "azureauth",
    # Long-tail infrastructure the share gate CANNOT reach, because each covers fewer
    # hosts than the largest real tenant does. Measured on dt=2026-08-01 as a share of
    # its family: wss-mobile 14%, us05web/us04web 16%, ark 21% -- all under
    # blackhatnoc's 20-ish%, so no ceiling separates them. Named here instead.
    # slack: the wss-* websocket tier. zoom: the us<NN>web meeting-join pool, zpns
    # (push), mpapis, xmppapi, file-paa, contactservice, ark.
    "wss-primary", "wss-backup", "wss-mobile", "edgeapi", "join",
    "zpns", "mpapis", "xmppapi", "file-paa", "contactservice", "ark",
    # us02web/us04web/us05web/us06web are handled by _INFRA_PATTERNS, not listed:
    # Zoom keeps adding regions and a literal list would go stale silently.
    # sharepoint's -my suffix is a PERSONAL OneDrive site (<tenant>-my), which does
    # name the employer, so it is deliberately NOT listed. stderr-my is not a company.
    "stderr", "stderr-my",
)

# Label SHAPES that are never a company, for the families that number their regions.
# A literal list cannot hold these: zoom already runs us02web/us04web/us05web/us06web
# and adds regions over time, so each new one would silently become an "employer" until
# somebody noticed. The measured examples are the numbered meeting-join pool and the
# machine-generated ids seen in sharepoint (`194775-ipv4v6fdse`) and slack
# (`api-6ff79abe`) -- a hex blob names nobody.
_INFRA_PATTERNS: tuple[str, ...] = (
    r'^[a-z]{2}[0-9]+web$',          # us05web, eu01web
    r'^[0-9]+-[a-z0-9]+$',           # 194775-ipv4v6fdse
    r'^[a-z]+-[0-9a-f]{8,}$',        # api-6ff79abe
    r'^[a-z]{1,3}[0-9]{1,3}$',       # us1, ap2, gw01
)

# A tenant label may not be shared by more than this share of its family's hosts.
#
# THE DENYLIST ABOVE CANNOT WIN ALONE, and this is the measured proof: on
# dt=2026-08-01 the top slack label-1 values were `edgeapi` (463 hosts, 93% of the
# family) and `wss-primary` (356, 71%) -- Slack-desktop infrastructure that is in no
# denylist, outranking the REAL tenants blackhatnoc (98, 20%) and specterops (18, 4%).
# Because org_tenant is MAX_BY(tenant, n), the infrastructure host WON: hundreds of
# hosts were attributed to an employer named "edgeapi".
#
# The structural insight is that a shared endpoint is shared BY DEFINITION -- every
# client of the family reaches it, so it trends toward 100% of the family's hosts,
# while a real employer only ever covers its own staff. 25% is set above the largest
# measured true tenant (blackhatnoc at 20%) and below the smallest measured infra
# label (files at 51%), so the gap it sits in is wide rather than tuned to the edge.
#
# This is the same shape as _OWNER_MAX_IPS: a label held by too many hosts does not
# identify anyone, and the ceiling is what turns a guess into a claim. It does NOT
# replace the denylist -- okta puts `login` and the real tenant `paloaltonetworks` at
# an identical 29% share, so neither test subsumes the other and both must pass.
_TENANT_MAX_FAMILY_SHARE = 25

# An owner_name may only be emitted when its label is this rare or rarer, counted in
# distinct IPs on the day. MEASURED, and the whole point of the gate: person-looking
# mDNS labels on 11-50 IPs (max 60) are shared AirPlay/companion-link endpoints in
# session rooms, and every single label above 10 IPs resolved to _airplay or
# _companion-link. Attributing one staffer's name to 60 strangers is the failure this
# prevents. At <=10 the distribution is 116 labels holding 344 IP-mentions.
_OWNER_MAX_IPS = 10

# Labels that name a room, an appliance or a service instead of a person. Bare
# service types are excluded structurally (the instance-name regex requires a first
# label that does not start with '_'), and '._sub.' records are subtype registrations
# that name nobody -- 38,023 of the in-scope .local rows.
_OWNER_STOPWORDS: tuple[str, ...] = (
    "conference", "meeting", "boardroom", "huddle", "training", "classroom",
    "apple tv", "appletv", "chromecast", "google home", "nest", "roku", "firetv",
    "sonos", "echo", "alexa", "printer", "print", "scanner", "mfp", "brother",
    "canon", "epson", "hp ", "lexmark", "xerox", "kiosk", "signage", "display",
    "projector", "camera", "sensor", "thermostat", "guest", "lobby", "reception",
    "shared", "public", "demo", "loaner", "spare", "test", "lab", "noc", "soc",
)

# Zeek writes '-' for an absent field, and the raw loader types every column as
# string, so the empty marker has to be filtered as a value rather than as NULL.
# '(empty)' is Zeek's marker for a present-but-empty SET/VECTOR field and it appears
# on 2,376 in-scope IPs in ssl's client-cert columns alone. It was missing here, so
# every consumer treated the literal text "(empty)" as a real value.
_EMPTY = "('', '-', '(empty)')"


def _noise_filter(column: str = "alert_name") -> str:
    return " AND ".join(
        f"UPPER({column}) NOT LIKE '{p}%'" for p in _NOISE_PREFIXES
    )


def _present(value_col: str) -> str:
    return f"{value_col} IS NOT NULL AND {value_col} NOT IN {_EMPTY}"


def _q(literal: str) -> str:
    """A SQL string literal with embedded quotes doubled."""
    return "'" + literal.replace("'", "''") + "'"


# An instance-named mDNS record: label 1 does not begin with '_'. Bare browse queries
# like '_companion-link._tcp.local' are on 1,903 IPs and name nobody, and they fail
# this structurally rather than by a blocklist. 484,407 of the in-scope .local rows
# are that one bare query.
_MDNS_INSTANCE = r"'^[^_.][^.]*\._[a-z0-9-]+\._(tcp|udp)\.local\.?$'"

# The possessive and hostname grammars that actually name a human, in priority order.
# THE APOSTROPHE IS U+2019, NOT ASCII. Measured on the in-scope .local rows: 58,170
# match the unicode form and only 2,992 the ASCII one, so a rule written with '' alone
# silently misses 95% of the evidence. Both are accepted.
_OWNER_STEM_RULES: tuple[str, ...] = (
    r"'^([a-z][a-z-]{1,20})(?:\x{2019}|'')s(?:[ -]|$)'",
    r"'^([a-z][a-z-]{2,20})s-(?:iphone|ipad|macbook|mac|air|pro|laptop|pc|phone|watch|mbp|imac)'",
    r"'^([a-z][a-z-]{2,20})-(?:iphone|ipad|macbook|mbp|imac|pc|laptop)(?:$|-)'",
    r"'^desktop-([a-z0-9]{5,15})$'",
)


def _owner_stem(label_col: str) -> str:
    """First stem rule that fires, or NULL. COALESCE keeps the rules in priority order."""
    arms = ",\n           ".join(
        f"NULLIF(REGEXP_EXTRACT({label_col}, {rule}, 1), '')"
        for rule in _OWNER_STEM_RULES
    )
    return f"COALESCE(\n           {arms}\n         )"


def _not_appliance(label_col: str) -> str:
    """No stopword appears in the label, matched at a WORD boundary.

    A bare '%nest%' rejected "ernest's macbook pro" -- a real person's device, and the
    NULL that results reads as absent evidence rather than a stopword collision, so
    nobody would ever know. 'lab' hits "delaborde", 'soc' hits "associate", 'test' hits
    "protester', 'echo' hits "echols". Multi-word stopwords ("apple tv", "google home")
    already carry their own boundary, so this only tightens the single-word ones.
    """
    terms = []
    for w in _OWNER_STOPWORDS:
        if w != w.strip() or " " in w:
            # Already boundary-bearing ('hp ', 'apple tv'): a substring test is right.
            terms.append(f"{label_col} NOT LIKE '%{w}%'")
        else:
            terms.append(
                f"NOT REGEXP_LIKE({label_col}, '(?:^|[^a-z]){w}(?:[^a-z]|$)')")
    return " AND ".join(terms)


def _not_infra(expr: str) -> str:
    """The label is neither a known infrastructure word nor an infrastructure SHAPE."""
    inner = ", ".join(f"'{w}'" for w in _INFRA_LABELS)
    pats = " AND ".join(
        f"NOT REGEXP_LIKE(LOWER({expr}), '{p}')" for p in _INFRA_PATTERNS
    )
    return f"(LOWER({expr}) NOT IN ({inner}) AND {pats})"


def _dominant(database: str, date_str: str, table: str, value_col: str,
              out_col: str, ip_col: str = "id_orig_h") -> str:
    """The single most-frequent `value_col` per host, already one row per host.

    Top-1 rather than a list because these are cross-network link keys: a device
    running one browser emits a dozen ja3s from its apps, and only the dominant
    one is stable enough to match the same device on another network.
    """
    return f"""(
  SELECT ip, {out_col} FROM (
    SELECT {ip_col} ip, {value_col} {out_col},
           ROW_NUMBER() OVER (PARTITION BY {ip_col} ORDER BY COUNT(*) DESC, {value_col}) rn
    FROM {database}.{table}
    WHERE dt = '{date_str}' AND {ip_col} IS NOT NULL AND {_present(value_col)}
    GROUP BY {ip_col}, {value_col}
  ) WHERE rn = 1
)"""


def _fqdn_labels(database: str, date_str: str, alias: str, out_col: str,
                 rules: tuple[tuple[str, tuple[str, ...]], ...], order: str,
                 use_dns: bool) -> str:
    """One row per host: a pipe-delimited list of the products it contacted.

    Matches on FQDN, from TLS SNI and (when `use_dns`) DNS query names both. Neither
    identifies the host -- `ip` is only the join key that attaches the finding to a
    host row.

    WHY BOTH SOURCES. Measured on dt=2026-08-01, in-scope: SNI reaches 571 hosts and
    DNS 492, but the union is 587 -- DNS finds 16 hosts SNI cannot, because a resolve
    that never completes a TLS handshake we captured leaves no server_name behind.
    The reverse is far larger (95 SNI-only), so SNI stays the primary source and DNS
    is the additive tail.

    Aggregated in its own CTE before anything joins it: ssl is ~7M rows/day, dns is
    larger still, and a host can hit hundreds of these names.

    The CASE is applied ONLY to rows that already passed `any_match`. That WHERE is
    not redundant with the CASE -- it prunes ~99% of rows before a 200-arm CASE is
    evaluated over them, which is the difference between a cheap scan and a slow one.
    """
    # A VALUES table of (needle, label, rank), joined rather than a CASE.
    #
    # WHY NOT A CASE. The obvious shape emits the whole predicate set THREE times --
    # once for the label, once for the rank, once for the pre-filter -- so the 203
    # security products became 406 WHEN arms over 891 LIKEs, and Athena answered with
    # INTERNAL_ERROR_QUERY_ENGINE: not a syntax error, the planner simply gave up. The
    # ai table (108 products) survived at half that size, which is what made the
    # failure look mysterious rather than structural.
    #
    # Joining on a generated suffix means the needle set is materialised ONCE and each
    # fqdn is matched by equality against an indexable key instead of by hundreds of
    # LIKEs. Same semantics, because `_domain_pred` only ever tested "equals the domain
    # or ends with .domain" -- which is exactly "one of this fqdn's own registrable
    # suffixes equals the needle".
    needles = ",\n      ".join(
        f"({_q(d)}, {_q(label)}, {i})"
        for i, (label, domains) in enumerate(rules)
        for d in domains
    )
    sources = [f"""        SELECT id_orig_h ip, LOWER(server_name) fqdn
        FROM {database}.ssl
        WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL
          AND {_present('server_name')}"""]
    if use_dns:
        # The trailing dot is stripped because Zeek writes the queried name verbatim
        # and a FQDN needle has no trailing dot. mDNS/.local and reverse lookups can
        # never match a public registrable domain, so they are pruned here rather
        # than left for the 200-arm CASE to reject one row at a time.
        sources.append(f"""        SELECT id_orig_h ip, RTRIM(LOWER(query), '.') fqdn
        FROM {database}.dns
        WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('query')}
          AND query NOT LIKE '%.local%' AND query NOT LIKE '%.arpa%'
          AND query LIKE '%.%'""")
    union = "\n        UNION ALL\n".join(sources)
    # The longest needle is the deepest suffix worth testing: a 3-label needle can only
    # be matched by a 3-label suffix, so generating more is wasted work.
    max_labels = max(d.count(".") + 1 for _, domains in rules for d in domains)
    # Every registrable-suffix candidate of the fqdn, shortest first. SPLIT once and
    # rebuild, rather than N REGEXP calls.
    #
    # THE CARDINALITY GUARD IS LOAD-BEARING: Trino arrays are 1-indexed and SLICE
    # rejects a start index below 1 with INVALID_FUNCTION_ARGUMENT, so a short name --
    # 'localhost' has one label, and the dns source can carry plenty -- would fail the
    # whole query rather than simply not matching. Emit NULL for a suffix deeper than
    # the fqdn has labels; CONTAINS never matches NULL, which is the desired outcome.
    suffixes = ", ".join(
        f"CASE WHEN CARDINALITY(parts) >= {n} THEN "
        f"ARRAY_JOIN(SLICE(parts, CARDINALITY(parts) - {n} + 1, {n}), '.') END"
        for n in range(2, max_labels + 1)
    )
    return f"""{alias} AS (
  SELECT ip, ARRAY_JOIN(SLICE(ARRAY_AGG(label ORDER BY {order}, label), 1, {_TOP_N}), ' | ')
           {out_col}
  FROM (
    -- MIN(rank) is what preserves first-match-wins: an fqdn under two needles of
    -- different products takes the one written earlier in the table.
    SELECT ip, label, SUM(n) n, MIN(rank) rank
    FROM (
      SELECT h.ip, h.n, t.label, t.rank
      FROM (
        SELECT ip, n, ARRAY[{suffixes}] cands
        FROM (
          SELECT ip, SPLIT(fqdn, '.') parts, n
          FROM (
            SELECT ip, fqdn, COUNT(*) n
            FROM (
{union}
            )
            GROUP BY ip, fqdn
          )
        )
      ) h
      -- INNER JOIN is the pre-filter: an fqdn matching no needle produces no row at
      -- all, so the ~99% of traffic that is not a tool never reaches the aggregation.
      JOIN (VALUES
      {needles}
      ) AS t (needle, label, rank) ON CONTAINS(h.cands, t.needle)
    )
    GROUP BY ip, label
  )
  GROUP BY ip
)"""


def _sw_part(col: str) -> str:
    return f"NULLIF(NULLIF(TRY_CAST({col} AS VARCHAR), '-'), '')"


def _user_col(tables: dict[str, set]) -> str | None:
    """The account-name column of known_users: `user_` or `user`.

    Tables created under the old reserved-word scheme (USA 2026) call it `user_`; tables created
    since the backtick-quoting change (Europe 2026) keep the real name `user`. Reading a fixed
    name made the build fail COLUMN_NOT_FOUND on whichever lake used the other one. Prefer the
    trailing-underscore form when both exist, matching resolve_field_index in the loader.
    """
    cols = tables.get("known_users", ())
    for c in ("user_", "user"):
        if c in cols:
            return c
    return None


def _inventory_source(tables: dict[str, set], date_str: str) -> str | None:
    """The relation entity_context reads host inventory from, or None.

    In order of preference:
      1. `asset_classification_derived`: served under that name when a RAW sensor log called
         `asset_classification` owns the plain name (see athena_refresh_lambda_v6).
      2. `asset_classification`, when this day has a built partition table. The stable name is
         a VIEW, and views are not in the catalog, so the day's table is the evidence. Builds
         are blue/green, so that table is `..._<day>_v<epoch>`; matching only the bare
         `..._<day>` meant a lake with no pre-blue/green tables silently lost the inventory.
      3. A real table named `asset_classification` that has the columns we read. A raw sensor
         log of that name has `ip` but no `hostname`, and reading it fails the whole build.
    """
    day = re.escape(date_str.replace("-", "_"))
    daily = lambda stable: any(  # noqa: E731
        re.fullmatch(rf"{re.escape(stable)}_{day}(?:_v\d+)?", t) for t in tables)
    if daily("asset_classification_derived"):
        return "asset_classification_derived"
    if daily("asset_classification"):
        return "asset_classification"
    cols = tables.get("asset_classification", ())
    if "ip" in cols and "hostname" in cols:
        return "asset_classification"
    return None


def build_entity_context_sql(database: str, date_str: str, tables: dict[str, set]) -> str | None:
    """One row per host_ip for `date_str`, merging every entity-shaped source.

    Uses FULL OUTER JOIN rather than starting from one spine: a host can appear in
    the inventory without alerting, or alert without ever being inventoried, and
    both are worth seeing. Starting from `alerts` would hide quiet hosts; starting
    from `asset_classification` would hide alerting hosts it never classified.

    Returns None if nothing joinable exists, so a partial catalog skips the step
    rather than writing a table of nulls.
    """
    have = lambda t: t in tables  # noqa: E731
    # Column-level too: a catalog where `ssl` exists but predates ja3 would make a
    # CTAS that fails, and one failed statement loses the whole rebuild.
    havecol = lambda t, c: c in tables.get(t, ())  # noqa: E731

    ctes: list[str] = []
    # (cte alias, ip column) in the order they get folded together
    parts: list[tuple[str, str]] = []

    ac_src = _inventory_source(tables, date_str)
    if ac_src:
        # PIN THE PARTITION. The stable `asset_classification` name is a VIEW that
        # UNIONs every retained day, not a pointer at today -- it was widened so that a
        # `WHERE dt = <older day>` stopped returning zero rows, and this CTE was the one
        # place of 22 in this file that never filtered dt. So SUM(connections)/mb_in/
        # mb_out silently became multi-day totals, and ARBITRARY(os_name)/MIN(first_seen)
        # could come from any retained day, all of it stamped with THIS date_str.
        # Measured: 108,686 rows on 2026-08-01 and 90,889 on 08-02, both summed into one
        # row per host. Every other source here is per-day, so this has to be too.
        ctes.append(f"""ac AS (
  SELECT ip,
         MIN(mac) mac, MIN(vendor_mac) vendor_mac,
         MIN(hostname) hostname, MIN(os_name) os_name,
         MIN(device_type) device_type, MIN(org_name) org_name,
         MIN(mgmt_tooling) mgmt_tooling,
         MIN(randomized_mac) randomized_mac,
         MIN(network_name) network_name, MIN(room_name) room_name,
         SUM(connections) connections, SUM(mb_in) mb_in, SUM(mb_out) mb_out,
         MIN(first_seen) first_seen, MAX(last_seen) last_seen,
         MIN(confidence) id_confidence
  FROM {database}.{ac_src}
  WHERE dt = '{date_str}'
  GROUP BY ip
)""")
        parts.append(("ac", "ip"))

    if have("alerts") or have("suricata_corelight"):
        # Two counts on purpose. `alert_count` excludes informational noise so it
        # matches the sidebar; `alert_count_all` keeps the raw total so a DNS
        # resolver's volume is still visible if someone asks for it.
        ctes.append(f"""al AS (
  SELECT orig_h ip,
         COUNT(*) alert_count_all,
         SUM(CASE WHEN {_noise_filter()} THEN 1 ELSE 0 END) alert_count,
         SUM(CASE WHEN severity IN ('critical','high') AND {_noise_filter()}
                  THEN 1 ELSE 0 END) high_alert_count,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT alert_type ORDER BY alert_type), 1, {_TOP_N}), ',') alert_types,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT CASE WHEN {_noise_filter()}
                    THEN alert_name END ORDER BY CASE WHEN {_noise_filter()}
                    THEN alert_name END), 1, {_TOP_N}), ' | ') top_alerts,
         MAX(ts_datetime) last_alert_at
  FROM {database}.alerts
  WHERE dt = '{date_str}' AND orig_h IS NOT NULL
  GROUP BY orig_h
)""")
        parts.append(("al", "ip"))

    uc = _user_col(tables)
    if have("known_users") and uc:
        # Observed account names. The highest-value identity signal in the data and
        # the most sensitive: an analyst asking "who is on this host" gets a real
        # answer. Sparse by nature (6 hosts today), so expect nulls.
        # `user` is a reserved word in Trino, so the column is always quoted.
        q = f'"{uc}"'
        ctes.append(f"""ku AS (
  SELECT host_ip ip,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT {q} ORDER BY {q}), 1, {_TOP_N}), ',') observed_users,
         COUNT(DISTINCT {q}) user_count,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT protocol ORDER BY protocol), 1, {_TOP_N}), ',') user_protocols
  FROM {database}.known_users
  WHERE dt = '{date_str}' AND host_ip IS NOT NULL AND {q} IS NOT NULL
  GROUP BY host_ip
)""")
        parts.append(("ku", "ip"))

    if have("known_services"):
        ctes.append(f"""ks AS (
  SELECT host_ip ip,
         COUNT(DISTINCT service) service_count,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT service ORDER BY service), 1, {_TOP_N}), ',') services,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT CAST(port_num AS VARCHAR) ORDER BY CAST(port_num AS VARCHAR)), 1, {_TOP_N}), ',') listening_ports
  FROM {database}.known_services
  WHERE dt = '{date_str}' AND host_ip IS NOT NULL AND service IS NOT NULL
  GROUP BY host_ip
)""")
        parts.append(("ks", "ip"))

    # observed_hostnames used to read known_names ALONE and came back empty for hosts
    # that plainly have a name. Measured on 10.220.198.27: known_names 0 rows, but
    # dhcp.host_name = 'iPhone' (36 rows) and 2,506 mDNS .local rows. rank orders the
    # sources by how directly the host claimed the name, so the SLICE keeps the best.
    hn_sources = []
    if havecol("known_names", "hostname"):
        hn_sources.append(f"""    SELECT host_ip ip, 1 rank, hostname v, COUNT(*) n
    FROM {database}.known_names
    WHERE dt = '{date_str}' AND host_ip IS NOT NULL AND {_present('hostname')}
    GROUP BY host_ip, hostname""")
    if havecol("dhcp", "host_name") and havecol("dhcp", "assigned_addr"):
        hn_sources.append(f"""    SELECT assigned_addr ip, 2 rank, host_name v, COUNT(*) n
    FROM {database}.dhcp
    WHERE dt = '{date_str}' AND {_present('assigned_addr')} AND {_present('host_name')}
    GROUP BY assigned_addr, host_name""")
    if havecol("dns", "query"):
        # The mDNS INSTANCE name only -- the same structural rule owner_name uses, so a
        # bare '_companion-link._tcp.local' browse query contributes no hostname.
        hn_sources.append(f"""    SELECT id_orig_h ip, 3 rank,
           REGEXP_EXTRACT(query, '^(.*)\\._[a-zA-Z0-9-]+\\._(?:tcp|udp)\\.local\\.?$', 1) v,
           COUNT(*) n
    FROM {database}.dns
    WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('query')}
      AND query LIKE '%.local%' AND query NOT LIKE '%._sub.%'
      AND REGEXP_LIKE(LOWER(query), {_MDNS_INSTANCE})
    GROUP BY id_orig_h, query""")
    if hn_sources:
        union = "\n    UNION ALL\n".join(hn_sources)
        ctes.append(f"""kn AS (
  SELECT ip, ARRAY_JOIN(SLICE(ARRAY_AGG(v ORDER BY rank, n DESC, v), 1, {_TOP_N}), ',')
           observed_hostnames
  FROM (
    SELECT ip, v, MIN(rank) rank, SUM(n) n
    FROM (
{union}
    )
    WHERE v IS NOT NULL AND v <> ''
    GROUP BY ip, v
  )
  GROUP BY ip
)""")
        parts.append(("kn", "ip"))

    # announced_domains was known_domains ALONE and empty for the same reason. The
    # mDNS SERVICE TYPES a host browses/advertises are the fallback: '_rdlink' and
    # '_companion-link' say "this host speaks Apple Continuity", which is exactly the
    # device-linking signal the column is for. Note the contrast with owner_name --
    # there a bare service type names NOBODY and is refused; here it is the value.
    ad_sources = []
    if havecol("known_domains", "domain"):
        ad_sources.append(f"""    SELECT host_ip ip, 1 rank, domain v, COUNT(*) n
    FROM {database}.known_domains
    WHERE dt = '{date_str}' AND host_ip IS NOT NULL AND {_present('domain')}
    GROUP BY host_ip, domain""")
    if havecol("dns", "query"):
        # '_services._dns-sd._udp.local' is the DNS-SD META-QUERY: "list every service
        # type on this link". EVERY mDNS speaker emits it, so the service-type regex
        # extracts a bogus '_dns-sd' from it that would rank at or near the top on
        # nearly every host and push the real _companion-link/_rdlink pairing signal
        # out of the {_TOP_N}-value slice. It names no service the host actually
        # speaks, so it is excluded rather than merely deprioritized.
        ad_sources.append(f"""    SELECT id_orig_h ip, 2 rank,
           REGEXP_EXTRACT(LOWER(query), '(_[a-z0-9-]+)\\._(?:tcp|udp)\\.local\\.?$', 1) v,
           COUNT(*) n
    FROM {database}.dns
    WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('query')}
      AND query LIKE '%.local%' AND query NOT LIKE '%._sub.%'
      AND NOT REGEXP_LIKE(LOWER(query), '_dns-sd\\._(?:tcp|udp)\\.local\\.?$')
    GROUP BY id_orig_h, LOWER(query)""")
    if ad_sources:
        union = "\n    UNION ALL\n".join(ad_sources)
        ctes.append(f"""kdom AS (
  SELECT ip, ARRAY_JOIN(SLICE(ARRAY_AGG(v ORDER BY rank, n DESC, v), 1, {_TOP_N}), ',')
           announced_domains
  FROM (
    SELECT ip, v, MIN(rank) rank, SUM(n) n
    FROM (
{union}
    )
    WHERE v IS NOT NULL AND v <> ''
    GROUP BY ip, v
  )
  GROUP BY ip
)""")
        parts.append(("kdom", "ip"))

    if have("uid_lookup") or have("conn"):
        # Session reach: how much of the network's activity this host accounts for,
        # and which log types it shows up in. This is the column that makes the
        # uid -> entity pivot worth doing in one query.
        ctes.append(f"""ul AS (
  SELECT orig_h ip,
         COUNT(DISTINCT uid) session_count,
         COUNT(DISTINCT log_type) log_type_count,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT log_type ORDER BY log_type), 1, {_TOP_N + 4}), ',') log_types
  FROM {database}.uid_lookup
  WHERE dt = '{date_str}' AND orig_h IS NOT NULL
  GROUP BY orig_h
)""")
        parts.append(("ul", "ip"))

    if havecol("ssl", "server_name"):
        # org_name already exists (from asset_classification); this is the WHY, so
        # an analyst can see whether "ACME" came from one SNI or four agreeing ones.
        kind_case = "\n               ".join(
            f"WHEN {pred} THEN '{kind}'" for kind, _, pred in _ORG_SNI
        )
        any_org = " OR ".join(f"({pred})" for _, _, pred in _ORG_SNI)
        tenant_case = "\n               ".join(
            f"WHEN {pred} THEN {_TENANT_OVERRIDE.get(kind, _TENANT)}"
            for kind, naming, pred in _ORG_SNI if naming
        )
        naming_kinds = ", ".join(f"'{k}'" for k, n, _ in _ORG_SNI if n)
        # A tenant that survived the denylist is the employer string; a family without
        # one only proves someone's IT owns the box, so it corroborates.
        named = f"COUNT(DISTINCT CASE WHEN tenant IS NOT NULL THEN kind END)"
        ctes.append(f"""org AS (
  SELECT ip,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT ev ORDER BY ev), 1, {_TOP_N}), ' | ') org_reasons,
         CASE WHEN {named} >= 2 THEN 'high'
              WHEN {named} = 1 AND COUNT(DISTINCT kind) >= 2 THEN 'high'
              WHEN {named} = 1 THEN 'medium'
              ELSE 'low' END org_confidence,
         MAX_BY(tenant, LPAD(CAST(COALESCE(CASE WHEN tenant IS NULL THEN 0 ELSE n END,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(tenant AS VARCHAR), '')) org_tenant,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT CASE WHEN tenant IS NOT NULL
                    THEN kind END ORDER BY CASE WHEN tenant IS NOT NULL
                    THEN kind END), 1, {_TOP_N}), ',') org_tenant_sources
  FROM (
    SELECT ip, kind, tenant, n,
           kind || ':' || COALESCE(tenant || '@', '') || sni ev
    FROM (
      -- Four gates, and all four must pass. The denylist and the share ceiling do NOT
      -- subsume each other: okta puts `login` and the real tenant `paloaltonetworks`
      -- at an identical 29% share, while `edgeapi` (93%) is in no denylist.
      SELECT ip, kind, sni, n,
             CASE WHEN kind IN ({naming_kinds}) AND {_not_infra('raw_tenant')}
                       AND LENGTH(raw_tenant) >= 3
                       AND NOT REGEXP_LIKE(raw_tenant, '^[0-9]+$')
                       AND 100.0 * label_hosts / family_hosts
                           <= {_TENANT_MAX_FAMILY_SHARE}
                  THEN raw_tenant END tenant
      FROM (
        -- The share gate needs the label's reach across the WHOLE family, which no
        -- single host's rows can show, so it is a window over the per-(host, label)
        -- set rather than a second pass over ssl.
        --
        -- THE DENOMINATOR IS DISTINCT HOSTS, NOT ROWS, and getting that wrong makes the
        -- gate silently useless: one host contributing several labels appears once per
        -- label, so slack's 500 hosts produce 2,275 rows. Measured against the row
        -- count, `edgeapi` scored 463/2275 = 20% and passed a 25% ceiling; against
        -- distinct hosts it is 463/500 = 93% and is correctly refused. COUNT(DISTINCT)
        -- is not a window function in Trino, so the host count comes from a
        -- DENSE_RANK over ip within the family -- its maximum is the distinct-ip count.
        SELECT ip, kind, sni, raw_tenant, n,
               COUNT(*) OVER (PARTITION BY kind, raw_tenant) label_hosts,
               MAX(ip_rank) OVER (PARTITION BY kind) family_hosts
        FROM (
          SELECT ip, kind, sni, raw_tenant, n,
                 DENSE_RANK() OVER (PARTITION BY kind ORDER BY ip) ip_rank
          FROM (
            SELECT ip, kind, raw_tenant,
                   MIN(sni) sni, SUM(n) n
            FROM (
              SELECT ip, kind, sni, raw_tenant, COUNT(*) n
              FROM (
                SELECT id_orig_h ip, sni,
                       CASE {kind_case}
                       END kind,
                       CASE {tenant_case}
                       END raw_tenant
                FROM (
                  SELECT id_orig_h, LOWER(server_name) sni
                  FROM {database}.ssl
                  WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL
                    AND {_present('server_name')}
                ) WHERE ({any_org})
              ) WHERE kind IS NOT NULL
              GROUP BY ip, kind, sni, raw_tenant
            )
            GROUP BY ip, kind, raw_tenant
          )
        )
      )
    )
  )
  GROUP BY ip
)""")
        parts.append(("org", "ip"))

        # Both tables live in tool_taxonomy: 108 AI products and 203 security
        # products, every needle anchored on a registrable-domain boundary. See that
        # module's docstring for the measured host counts and the deliberate
        # omissions (events.data.microsoft.com, Datadog RUM, doh.opendns.com).
        use_dns = havecol("dns", "query")

        # Count-ranked: the assistant a host actually uses is the one it handshakes
        # with most, and a single stray CDN hit should not lead the cell.
        ctes.append(_fqdn_labels(database, date_str, "ai", "ai_tools",
                                 tool_taxonomy.ai_label_rules(), "n DESC", use_dns))
        parts.append(("ai", "ip"))

        # Class-ranked rather than count-ranked: an EDR chatting constantly and an MDM
        # checking in hourly are equally interesting, so a stable class order beats
        # volume. security_label_rules() is already sorted by SECURITY_CLASS_ORDER,
        # and ORDER BY label is what preserves that through the SLICE -- the labels
        # are 'EDR:...' / 'MDM:...' so lexical order is NOT class order. Rank
        # explicitly instead.
        ctes.append(_fqdn_labels(database, date_str, "sec", "security_tools",
                                 tool_taxonomy.security_label_rules(),
                                 "rank", use_dns))
        parts.append(("sec", "ip"))

    own_labels = []
    if havecol("dns", "query"):
        # Only INSTANCE-NAMED mDNS records. 3.66M in-scope .local rows, of which
        # 484,407 are the bare '_companion-link._tcp.local' browse query on 1,903 IPs
        # that names nobody, and 38,023 are '._sub.' subtype registrations.
        own_labels.append(f"""    SELECT id_orig_h ip, 'mdns' src,
           LOWER(REGEXP_EXTRACT(query, '^(.*)\\._[a-z0-9-]+\\._(?:tcp|udp)\\.local\\.?$', 1)) label
    FROM {database}.dns
    WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('query')}
      AND query LIKE '%.local%' AND query NOT LIKE '%._sub.%'
      AND REGEXP_LIKE(query, {_MDNS_INSTANCE})""")
    if havecol("known_names", "hostname"):
        own_labels.append(f"""    SELECT host_ip ip, 'known_names' src,
           LOWER(REGEXP_REPLACE(hostname, '\\.local\\.?$', '')) label
    FROM {database}.known_names
    WHERE dt = '{date_str}' AND host_ip IS NOT NULL AND {_present('hostname')}""")
    if own_labels:
        # Corroboration: a stem that also matches this IP's DHCP hostname was set by
        # the device itself, not just announced, so it is the one thing that lifts a
        # single-IP label to 'high'.
        if havecol("dhcp", "host_name") and havecol("dhcp", "assigned_addr"):
            dhcp_stem = f"""  dhcp_stem AS (
    SELECT assigned_addr ip, {_owner_stem('LOWER(host_name)')} stem
    FROM {database}.dhcp
    WHERE dt = '{date_str}' AND {_present('assigned_addr')} AND {_present('host_name')}
    GROUP BY assigned_addr, host_name
  ),"""
            dhcp_join = "LEFT JOIN dhcp_stem d ON d.ip = s.ip AND d.stem = s.stem"
            corroborated = "MAX(CASE WHEN d.stem IS NOT NULL THEN 1 ELSE 0 END)"
        else:
            dhcp_stem, dhcp_join, corroborated = "", "", "0"
        union = "\n    UNION ALL\n".join(own_labels)
        # owner_name is emitted ONLY when the label is rare. See _OWNER_MAX_IPS: every
        # person-looking label above that ceiling was a shared AirPlay/companion-link
        # endpoint, so the gate is the difference between naming an owner and libelling
        # up to 60 strangers with one staffer's name.
        ctes.append(f"""own AS (
  WITH lab AS (
{union}
  ),
  stems AS (
    SELECT ip, src, label, {_owner_stem('label')} stem
    FROM lab
    WHERE label IS NOT NULL AND label <> '' AND {_not_appliance('label')}
    GROUP BY ip, src, label
  ),
  s AS (SELECT * FROM stems WHERE stem IS NOT NULL),
  rare AS (SELECT label, COUNT(DISTINCT ip) nip FROM s GROUP BY label),
  -- The ceiling has to bind the value actually emitted. Gating labels alone was
  -- measured to leak: two labels that are individually rare ("<first>’s mbp" and
  -- "<first>s-iphone") share one stem, so 3 stems still reached up to 14 IPs. A
  -- stem on many IPs is either a shared endpoint or a common given name, and
  -- neither identifies a person.
  rare_stem AS (SELECT stem, COUNT(DISTINCT ip) snip FROM s GROUP BY stem),
{dhcp_stem}
  scored AS (
    SELECT s.ip, s.stem, s.label, s.src, r.nip, rs.snip, {corroborated} corroborated
    FROM s
    JOIN rare r ON r.label = s.label
    JOIN rare_stem rs ON rs.stem = s.stem
    {dhcp_join}
    WHERE r.nip <= {_OWNER_MAX_IPS} AND rs.snip <= {_OWNER_MAX_IPS}
    GROUP BY s.ip, s.stem, s.label, s.src, r.nip, rs.snip
  )
  SELECT ip,
         MAX_BY(stem, LPAD(CAST(COALESCE(score,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(stem AS VARCHAR), '')) owner_name,
         MAX_BY(src || ':' || label || ' (' || CAST(nip AS VARCHAR) || ' ip, stem '
                || CAST(snip AS VARCHAR) || ' ip)', LPAD(CAST(COALESCE(score,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(stem AS VARCHAR), '') || '|' || COALESCE(CAST(label AS VARCHAR), '') || '|' || COALESCE(src, '')) owner_name_source,
         CASE WHEN MAX(score) >= 300 THEN 'high'
              WHEN MAX(score) >= 200 THEN 'medium'
              ELSE 'low' END owner_name_confidence
  FROM (
    SELECT ip, stem, label, src, nip, snip,
           CASE WHEN snip = 1 THEN 200 WHEN snip <= 3 THEN 100 ELSE 0 END
           + CASE WHEN corroborated = 1 THEN 150 ELSE 0 END
           + CASE WHEN src = 'known_names' THEN 50 ELSE 0 END score
    FROM scored
  )
  GROUP BY ip
)""")
        parts.append(("own", "ip"))

    if havecol("conn", "remote_country"):
        # NOT the `geo` table: it has 4 rows. Destination country majority share off
        # conn is the only geo signal with real coverage.
        #
        # THE ISO2 GUARD IS LOAD-BEARING. `remote_country` is a VARCHAR the loader
        # does not validate, and on dt=2026-08-01 only 6.96M of 44.3M in-scope rows
        # hold an actual country code. The rest are 40-char hex hashes (22.1M rows /
        # 3,249 IPs) and stringified floats. Without the regexp the majority share is
        # usually a hash, so home_region shipped a hex blob as a "country" at medium
        # or high confidence. Reject anything that is not two uppercase letters.
        #
        # No timezone term. A UTC peak hour was tried and measured: it moves 4.12h
        # between consecutive days for the same host and 0 of 96 APAC-ccTLD hosts
        # peaked in the APAC business day, because it tracks the venue's schedule
        # rather than where anyone lives. An unfalsifiable residency claim about a
        # real attendee is worse than no claim.
        #
        # One pass over a 40M-row table: group by (ip, country) once and derive the
        # share with a window function instead of scanning twice.
        ctes.append(f"""home AS (
  SELECT ip, home_region,
         CASE WHEN pct >= 60 THEN 'high'
              WHEN pct >= 35 THEN 'medium'
              ELSE 'low' END home_confidence,
         'geo:' || CAST(pct AS VARCHAR) || '% conns to ' || home_region home_reasons
  FROM (
    SELECT ip,
           MAX_BY(country, LPAD(CAST(COALESCE(country_c,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(country AS VARCHAR), '')) home_region,
           CAST(ROUND(100.0 * MAX(country_c) / ARBITRARY(total_c)) AS INTEGER) pct
    FROM (
      SELECT ip, country,
             SUM(c) OVER (PARTITION BY ip, country) country_c,
             SUM(c) OVER (PARTITION BY ip) total_c
      FROM (
        SELECT id_orig_h ip, remote_country country, COUNT(*) c
        FROM {database}.conn
        WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL
          AND {_present('remote_country')}
          AND REGEXP_LIKE(remote_country, '^[A-Z]{{2}}$')
        GROUP BY id_orig_h, remote_country
      )
    )
    GROUP BY ip
  )
)""")
        parts.append(("home", "ip"))

    if havecol("dns", "query"):
        # A laptop still configured for its employer's AD appends that domain to every
        # short name it looks up, so wpad / _ldap._tcp / _msdcs queries leak the
        # employer's internal domain. Measured in-scope: 206 hosts, 485 domains
        # (wpad 160, _msdcs 143, _ldap 72). Genuinely additive rather than a rederivation
        # of the SNI signal -- these are overwhelmingly NXDOMAIN, so no TLS handshake
        # ever happens and no server_name can ever name them.
        #
        # _msdcs and _ldap are Active Directory itself and only a domain member emits
        # them; wpad is a plain search-suffix artifact any DHCP client will emit, so it
        # is the weaker of the two.
        ad_ranked = "MAX(CASE WHEN kind IN ('msdcs','ldap') THEN 2 ELSE 1 END)"
        ctes.append(f"""idom AS (
  SELECT ip,
         MAX_BY(dom, LPAD(CAST(COALESCE(rank,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(dom AS VARCHAR), '')) internal_domain,
         ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT kind || ':' || dom ORDER BY kind || ':' || dom), 1, {_TOP_N}), ' | ')
           internal_domain_reasons,
         CASE WHEN {ad_ranked} = 2 THEN 'high' ELSE 'medium' END internal_domain_confidence
  FROM (
    SELECT ip, dom, kind, COUNT(*) rank
    FROM (
      SELECT ip, kind,
             COALESCE(
               REGEXP_EXTRACT(q, '^_(?:ldap|kerberos)\\._tcp\\.(?:dc\\._msdcs\\.|[a-z0-9-]+\\._sites\\.(?:dc\\._msdcs\\.)?)?([a-z0-9-]+(?:\\.[a-z0-9-]+)+)\\.?$', 1),
               REGEXP_EXTRACT(q, '_msdcs\\.([a-z0-9-]+(?:\\.[a-z0-9-]+)+)\\.?$', 1),
               REGEXP_EXTRACT(q, '^wpad\\.([a-z0-9-]+(?:\\.[a-z0-9-]+)+)\\.?$', 1)
             ) dom
      FROM (
        SELECT id_orig_h ip, LOWER(query) q,
               CASE WHEN REGEXP_LIKE(LOWER(query), '_msdcs\\.') THEN 'msdcs'
                    WHEN LOWER(query) LIKE 'wpad.%' THEN 'wpad'
                    ELSE 'ldap' END kind
        FROM {database}.dns
        WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('query')}
          AND REGEXP_LIKE(LOWER(query),
              '^(wpad\\.|_ldap\\._tcp\\.|_kerberos\\._tcp\\.)|_msdcs\\.')
      )
    )
    WHERE dom IS NOT NULL AND dom <> ''
      AND NOT REGEXP_LIKE(dom, '(^|\\.)(local|arpa|lan|home|internal|localdomain|localhost)$')
      AND dom NOT LIKE '%blackhat%'
    GROUP BY ip, dom, kind
  )
  GROUP BY ip
)""")
        parts.append(("idom", "ip"))

    if havecol("ssl", "client_issuer") and havecol("ssl", "client_subject"):
        # mTLS enrolment, not SNI guessing: a client certificate was ISSUED to this
        # device by whoever manages it. Measured in-scope on 375 hosts having any
        # client-cert field, 216 with an issuer O=, of which 105 hosts / 48 orgs are
        # employer-specific CAs and 106 a SASE vendor's inspection CA.
        #
        # THE RAW client_subject IS NEVER STORED. Measured, it carries a person's name,
        # work email, employer and office in a single string: 28 in-scope hosts have an
        # emailAddress= in it and 175 an O=. Only a SHA-256 of the DN ships, so an
        # analyst can still prove two sightings are the same certificate and pivot on
        # it, without entity_context becoming a directory of attendees' work emails.
        # The issuer organisation is kept because it names the employer or its MDM, not
        # the human, and the class is deliberately coarse.
        vend = {
            "mdm": ("jamf", "kandji", "microsoft", "intune", "apple", "airwatch",
                    "workspace one", "vmware", "mosyle", "addigy", "jumpcloud"),
            "sase": ("zscaler", "netskope", "palo alto", "cloudflare", "cisco",
                     "fortinet", "forcepoint"),
            "public_ca": ("digicert", "sectigo", "globalsign", "entrust",
                          "let''s encrypt", "godaddy", "amazon", "verisign",
                          "thawte", "comodo"),
        }
        # WORD-ANCHORED, not substring. `io` is an ORGANISATION name, so the boundary
        # is a word boundary rather than a domain one: 'cisco' as a bare substring
        # matches the issuer O=City and County of San Fran-CISCO, which would report a
        # municipal employer CA as a SASE vendor's inspection CA -- inverting the single
        # strongest employer-attribution signal in this module. Same class as 'cros'
        # matching Microsoft-CryptoAPI. \b is not portable across Trino's regex modes,
        # so the boundary is spelled as an explicit non-letter lookaround.
        def _word_alt(words):
            alts = "|".join(words)
            return f"(?:^|[^a-z])(?:{alts})(?:[^a-z]|$)"

        cls_case = "\n                    ".join(
            f"WHEN REGEXP_LIKE(io, '{_word_alt(v)}') THEN '{k}'"
            for k, v in vend.items()
        )
        ctes.append(f"""mtls AS (
  SELECT ip,
         MAX_BY(io, LPAD(CAST(COALESCE(n,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(io AS VARCHAR), '')) client_cert_issuer_org,
         MAX_BY(cls, LPAD(CAST(COALESCE(n,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(cls AS VARCHAR), '')) client_cert_class,
         MAX_BY(dn_hash, LPAD(CAST(COALESCE(n,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(dn_hash AS VARCHAR), '')) client_cert_subject_hash,
         'mtls:' || MAX_BY(cls, LPAD(CAST(COALESCE(n,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(cls AS VARCHAR), '')) || COALESCE(':' || MAX_BY(io, LPAD(CAST(COALESCE(n,0) AS VARCHAR), 12, '0') || '|' || COALESCE(CAST(io AS VARCHAR), '')), '')
           client_cert_reasons
  FROM (
    SELECT ip, io, dn_hash, n,
           CASE WHEN io IS NULL THEN 'unnamed_issuer'
                {cls_case}
                ELSE 'employer_specific' END cls
    FROM (
      SELECT id_orig_h ip,
             NULLIF(LOWER(TRIM(REGEXP_EXTRACT(client_issuer,
               '(?i)(?:^|,)\\s*O=([^,]+)', 1))), '') io,
             CASE WHEN {_present('client_subject')}
                  THEN LOWER(TO_HEX(SHA256(TO_UTF8(client_subject)))) END dn_hash,
             COUNT(*) n
      FROM {database}.ssl
      WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL
        AND ({_present('client_issuer')} OR {_present('client_subject')})
      GROUP BY id_orig_h, client_issuer, client_subject
    )
  )
  GROUP BY ip
)""")
        parts.append(("mtls", "ip"))

    if havecol("ssl", "ja3"):
        ctes.append("j3 AS " + _dominant(database, date_str, "ssl", "ja3", "client_ja3"))
        parts.append(("j3", "ip"))

    if havecol("ssh", "hassh"):
        # 108 hosts today. Kept anyway: an SSH client fingerprint is rare enough that
        # a match across two IPs is near-certainly the same device.
        ctes.append("hsh AS " + _dominant(database, date_str, "ssh", "hassh", "client_hassh"))
        parts.append(("hsh", "ip"))

    if havecol("software", "host"):
        # `software` keys on `host`, NOT id_orig_h. Nothing else in the catalog does
        # this, and joining on id_orig_h silently yields an all-null column.
        # `host` is quoted because reserved words only take backticks in DDL.
        #
        # version_minor2/minor3 are browser build numbers that roll daily, so they
        # would churn this cell without telling an analyst anything.
        ver = (f"COALESCE(' ' || {_sw_part('version_major')}, '')"
               f" || COALESCE('.' || {_sw_part('version_minor')}, '')"
               f" || COALESCE(' ' || {_sw_part('version_addl')}, '')")
        ctes.append(f"""sw AS (
  SELECT ip, ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT product ORDER BY product), 1, {_TOP_N}), '; ') os_versions
  FROM (
    SELECT "host" ip, TRIM(name || {ver}) product
    FROM {database}.software
    WHERE dt = '{date_str}' AND "host" IS NOT NULL AND {_present('name')}
    GROUP BY "host", name, version_major, version_minor, version_addl
  )
  GROUP BY ip
)""")
        parts.append(("sw", "ip"))

    du_sources = []
    if havecol("ntlm", "username") and havecol("ntlm", "domainname"):
        # Normalized to kerberos' user@REALM shape rather than DOMAIN\user: a lone
        # backslash in a Trino string literal is not escape-processed, and every
        # consumer downstream would have to guess whether it was doubled.
        du_sources.append(f"""    SELECT id_orig_h ip, username || '@' || domainname principal
    FROM {database}.ntlm
    WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('username')}
      AND {_present('domainname')}""")
    if havecol("kerberos", "client"):
        du_sources.append(f"""    SELECT id_orig_h ip, client principal
    FROM {database}.kerberos
    WHERE dt = '{date_str}' AND id_orig_h IS NOT NULL AND {_present('client')}""")
    if du_sources:
        # 1 ntlm row and 20 kerberos rows at this show, so this is opportunistic: a
        # populated cell is a gift, an empty one is the norm and not a bug.
        union = "\n    UNION ALL\n".join(du_sources)
        ctes.append(f"""du AS (
  SELECT ip, ARRAY_JOIN(SLICE(ARRAY_AGG(DISTINCT principal ORDER BY principal), 1, 3), ',') domain_user
  FROM (
{union}
  )
  GROUP BY ip
)""")
        parts.append(("du", "ip"))

    if not parts:
        return None

    # FULL OUTER so a host present in any single source still gets a row.
    first = parts[0][0]
    coalesce_chain = ", ".join(f"{a}.ip" for a, _ in parts)
    ip_expr = f"COALESCE({coalesce_chain})" if len(parts) > 1 else f"{first}.ip"

    joins = ""
    for alias, _ in parts[1:]:
        prior = ", ".join(f"{a}.ip" for a, _ in parts[:parts.index((alias, "ip"))])
        joins += f"\nFULL OUTER JOIN {alias} ON {alias}.ip = COALESCE({prior})"

    select_cols = [f"  {ip_expr} ip"]
    known_aliases = {a for a, _ in parts}
    for alias, cols in (
        ("ac", ["mac", "vendor_mac", "hostname", "os_name", "device_type", "org_name",
                "mgmt_tooling", "randomized_mac", "network_name", "room_name",
                "connections", "mb_in", "mb_out", "first_seen", "last_seen",
                "id_confidence"]),
        ("al", ["alert_count", "alert_count_all", "high_alert_count", "alert_types",
                "top_alerts", "last_alert_at"]),
        ("ku", ["observed_users", "user_count", "user_protocols"]),
        ("ks", ["service_count", "services", "listening_ports"]),
        ("kn", ["observed_hostnames"]),
        ("kdom", ["announced_domains"]),
        ("ul", ["session_count", "log_type_count", "log_types"]),
        ("org", ["org_confidence", "org_reasons", "org_tenant", "org_tenant_sources"]),
        ("ai", ["ai_tools"]),
        ("sec", ["security_tools"]),
        ("own", ["owner_name", "owner_name_source", "owner_name_confidence"]),
        ("idom", ["internal_domain", "internal_domain_confidence",
                  "internal_domain_reasons"]),
        ("mtls", ["client_cert_issuer_org", "client_cert_class",
                  "client_cert_subject_hash", "client_cert_reasons"]),
        ("home", ["home_region", "home_confidence", "home_reasons"]),
        ("j3", ["client_ja3"]),
        ("hsh", ["client_hassh"]),
        ("sw", ["os_versions"]),
        ("du", ["domain_user"]),
    ):
        for c in cols:
            select_cols.append(f"  {alias}.{c} {c}" if alias in known_aliases
                               else f"  CAST(NULL AS VARCHAR) {c}")
    select_cols.append(f"  '{date_str}' dt")

    return ("WITH " + ",\n".join(ctes) + "\nSELECT\n" + ",\n".join(select_cols)
            + f"\nFROM {first}" + joins)


def table_name(date_str: str) -> str:
    return f"entity_context_{date_str.replace('-', '_')}"


def build_ctas(database: str, date_str: str, tables: dict[str, set]) -> str | None:
    """CREATE TABLE AS for one partition.

    Materialized, not a view: this is seven aggregations over the largest tables in
    the catalog, so evaluating it per query would be slow and expensive. The hourly
    rebuild keeps it current and reads stay cheap.
    """
    body = build_entity_context_sql(database, date_str, tables)
    if not body:
        return None
    return f"CREATE TABLE {database}.{table_name(date_str)} AS\n{body}"
