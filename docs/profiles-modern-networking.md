# Modern network profiles in 0.4.0

Use Profiles → Import File for Clash YAML or a WireGuard `.conf` file.
WireGuard import supports one peer, a numeric IPv4/IPv6 interface address,
endpoint, MTU, keepalive, optional preshared key and up to two numeric DNS
servers. IPv4/IPv6 default-route AllowedIPs are preserved in the actual peer.
Multi-peer configurations, split AllowedIPs, search domains and wg-quick shell
hooks are rejected before saving; they are not silently discarded or executed.
Keys are extracted into the existing credential vault.

Clash `select` and `url-test` groups preserve their different selection behavior.
For automatic groups, the probe URL, interval and tolerance reach the runtime;
explicit zero tolerance remains zero. Interval is bounded to 30–86400 seconds.
An imported `fallback` group is not converted into a fastest-node group.
Clash `dialer-proxy` creates an outbound detour. All group and detour references
are checked together for cycles before import.

The JSON profile editor also accepts the following optional policies.
Existing profiles retain their canonical form when these fields are absent.
Changing a profile document follows the normal profile/credential replacement
transaction; saved node selections remain separate from that document.

## Tailscale exit node

A profile can carry `tailscale` nodes. Each joins its configured tailnet and
sends the traffic routed to it through one exit node, such as a machine at
home or an exit host:

```json
{
  "type": "tailscale",
  "tag": "home",
  "exit_node": "home-mac",
  "auth_key_credential_ref": {
    "id": "77777777-7777-4777-8777-777777777777",
    "kind": "tailscale_auth_key"
  },
  "control_server": "https://headscale.example.com",
  "hostname": "office-mac",
  "accept_routes": false,
  "exit_node_allow_lan_access": false
}
```

`exit_node` is the exit node's machine name or tailnet address. The auth key
is a credential like a WireGuard key: it is provisioned once through the
credentials prompt, or extracted from an imported sing-box `endpoints` entry,
and never stored in the profile. `control_server` (an https URL; sing-box's
`control_url`), `hostname`,
`accept_routes` and `exit_node_allow_lan_access` are optional; without them
the node uses Tailscale's coordination server, the computer's hostname, no
advertised routes and no LAN access through the exit node.

The node only uses an exit node. Advertising routes, offering this Mac as an
exit node, Tailscale SSH, Taildrop, ephemeral registration and a system
interface are refused, in the profile and at import. An endpoint may use
a declared upstream through the profile's `detours` map.

Each registration has a private directory under its runtime's working directory.
The profile ID, endpoint tag, credential reference and control URL identify
the registration across reordering and exit-node selection. Use a reusable
auth key for distinct registrations, including the separate Mac proxy and TUN
process owners.

When upgrading a stored Mac profile with a single Tailscale endpoint, that
endpoint keeps its existing registration, including when another endpoint is
added. Changing its identity gives it a new registration. Older profiles with
multiple endpoints may have one ambiguous state file. Each endpoint in those
profiles registers separately, and the old file is retained for recovery.
Deleting a profile leaves its registration directories and tailnet entries.

The latency test measures a Tailscale node only while the core runs its profile. With the core
off, the node and any selector or detour using it report unsupported. A
selector with another saved choice can still measure that choice.

## TLS 1.3 and hybrid key exchange

Add the following to the existing TLS object of a compatible TLS-based node:

```json
{
  "enabled": true,
  "server_name": "proxy.example.com",
  "min_version": "1.3",
  "curve_preferences": ["X25519MLKEM768"]
}
```

This requires the hybrid X25519/ML-KEM-768 exchange. A classical-only peer is
rejected. To permit classical compatibility explicitly, include `"X25519"`
as another curve. Certificate authentication remains the standard TLS
certificate mechanism; this option is not a claim of post-quantum certificate
signatures or provider-specific post-quantum WireGuard.

Explicit curves require standard TLS. The pinned uTLS/Reality adapters do not
honor those curve settings, so combining them is rejected. ECH requires
`min_version: "1.3"` and an enabled `ech` object containing `config`: an array
of public `ECH CONFIGS` PEM strings supplied by the server operator.
No ECH key file or implicit bootstrap DNS discovery is read. A Clash node's
`ech-opts` with `enable: true` and an inline base64 `config` imports as that
PEM block with TLS 1.3; an empty `config`, which Mihomo would look up over DNS,
and `query-server-name` are refused.
Reality and ECH cannot be combined. Reality also requires an enabled `utls`
object with an explicit fingerprint, because the pinned sing-box builds its
Reality client only on uTLS; the profile is rejected rather than given a
default fingerprint. `reality.support_x25519mlkem768: true` keeps the
X25519MLKEM768 key share ahead of X25519 in the hello, which Reality servers
since XTLS/REALITY 8cdf7bf require; upstream sing-box strips it. It requires
the `chrome` uTLS fingerprint and stays off unless a node asks for it.

## DNS transports

### 0.5 preview bootstrap policy

The next preview reuses suitable encrypted transports from `dns.servers` when
`dns.bootstrap_servers` is absent. Each inherited resolver must have a usable
numeric address and either an omitted route or explicit `direct` route. Its
transport, port, TLS identity, certificate policy and configured order are
preserved. Equivalent direct transports are deduplicated. Ordinary DNS keeps
its original routing policy; only proxy-endpoint bootstrap uses the independent
connection. Explicit `selected` or `rules` routes are never changed into direct
bootstrap connections.

An explicit `bootstrap_servers` pool always wins. If no eligible profile
transport exists, the application bootstrap defaults retain their prior
behavior. Failure of an inherited encrypted pool does not add a plaintext
fallback. Named DNS endpoints still require explicit numeric bootstrap and
disabled IPv6 still rejects IPv6-only DNS endpoints. No profile migration,
credential replacement or system DNS change is performed by this projection.

This source change is not present in frozen preview 50019. Its installed
same-node HTTP/SOCKS5 test passed with an explicit encrypted bootstrap setting;
the automatic selection still requires a new signed preview and installed
validation.

### Supported profile transports

The optional top-level `dns.servers` array accepts one primary resolver and one
optional fallback. Supported types are `udp`, `tcp`, `tls` (DoT), `quic`
(DoQ), `https` (DoH), and `h3` (DoH over HTTP/3). For example:

```json
{
  "dns": {
    "servers": [{
      "type": "https",
      "server": "1.1.1.1",
      "server_port": 443,
      "path": "/dns-query",
      "tls": {
        "enabled": true,
        "server_name": "cloudflare-dns.com",
        "min_version": "1.3"
      }
    }]
  }
}
```

Resolver dial addresses are numeric; the TLS name is verified separately.
Encrypted transports require certificate verification. DNS follows the
selected outbound. If the profile explicitly selects DIRECT, the runtime's
ordinary direct dialer is used. Proxy failure never causes a direct fallback.
UDP DNS inside a WireGuard connection is carried by that encrypted tunnel;
UDP DNS in a DIRECT profile is ordinary unencrypted DNS.

Clash DNS import preserves one or two numeric `nameserver` endpoints, a pair
of numeric `default-nameserver` bootstrap resolvers, `dns.ipv6`, exact hosts
IP mappings and blacklist fake-IP filters (exact names, `+.` suffixes,
`*.` single-level subdomains and `*` single-label hostnames). Unsupported DNS
policy fields are reported before saving.
Fallback filters, nameserver policies and hosts aliases remain unsupported.

Fake-IP applies to TUN and combined TUN/System Proxy mode. The app-owned IPv4
pool is `198.19.0.0/16`, separate from its tunnel interface subnet; the optional
IPv6 pool is `2001:2:ffff::/48`. Imported default Clash benchmark pools are
adapted to this network plan. Arbitrary custom pools require explicit support.
Exclusions and hosts get real answers. `dns.ipv6: false` returns an empty
successful AAAA answer. Fake-IP mappings persist in the tunnel owner's cache;
System Proxy alone does not publish fake addresses it cannot intercept.

Fake addresses answer only lookups that arrive through the tunnel, whose
connections come back through it. Lookups through the proxy listeners and the
controller's DNS query get real answers. The tunnel answers the app's own
system lookups too, so while a tunnel runs, subscription and provider
downloads ask the engine's resolver through the controller instead. As in
every mode, they connect only to globally reachable addresses, so a pool
address is always refused.

## Reproduce protocol checks

After preparing the pinned toolchains and patched engine source, run:

```sh
CFW_RELEASE_RUST_TOOLCHAIN=private \
CFW_TOOLCHAIN_ROOT=/absolute/toolchains \
/bin/bash -p scripts/test_advanced_protocols.sh \
  /absolute/patched-sing-box-source 192.168.1.10
```

Use the test Mac's own IPv4 address. The checks create temporary authenticated
protocol servers and DNS/echo listeners. They use generated test keys and a
temporary certificate trust store, without changing macOS networking. Under
the race detector they verify real payloads through WireGuard, Hysteria2
(salamander and gecko obfuscation), TUIC, AnyTLS, VMess, Shadowsocks 2022 and
VLESS Reality peers, each of which must refuse a wrong credential, plus
automatic selection, multihop failure behavior, DNS transports and policy,
and server-observed hybrid TLS, ECH and Reality key exchange. The Reality check
leaves out the `xtls-rprx-vision` flow, whose upstream implementation the race
detector's pointer checks reject. Installed System Proxy/TUN acceptance remains
a separate check.
