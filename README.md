# gtor

A Tor client written from scratch in pure Go, built to the Tor specification.
No C, no cgo, no `tor` binary.

Status: **M1 to M5 done** (padding and live conformance checks remain). gtor can bootstrap from a fallback directory,
verify the consensus against the directory authorities, download
microdescriptors, build three-hop circuits, carry streams and connect to v3
onion services (`.onion` addresses, with optional client auth and
vanguards-lite). Live testing against the real network is done with
`cmd/gtor-check` (see below). `cmd/gtor` runs it as a SOCKS5 proxy, a
drop-in for a tor `SocksPort`:

```sh
go run ./cmd/gtor -socks 127.0.0.1:9050 -data ~/.gtor
```

```go
c, err := gtor.New(gtor.Config{DataDir: "/var/lib/myapp/tor"})
err = c.Bootstrap(ctx)
conn, err := c.DialIsolated(ctx, "engagement-42", "tcp", "example.com:443")
``` See [PLAN.md](PLAN.md) for milestones and the test strategy.

| Package | What it implements | Spec |
|---|---|---|
| `cell` | link cells (fixed / variable, v4+ circuit IDs), VERSIONS, CREATE2 / CREATED2, relay cell bodies | tor-spec §3, §4.1, §5.1, §6.1 |
| `crypto/ntor` | ntor handshake (client and server), KDF-RFC5869, circuit key expansion | tor-spec §5.1.4, §5.2.2 |
| `crypto/hsntor` | onion-service ntor (INTRODUCE / RENDEZVOUS), rendezvous key expansion | rend-spec-v3 §3.3.2, §4.2.1 |
| `crypto/relaycrypto` | onion encryption, recognized + running digest, AES-128/SHA-1 and AES-256/SHA3-256 hops | tor-spec §5.5, §6.1 |
| `onion` | v3 addresses, time periods, Ed25519 key blinding, subcredentials, HSDir indices | rend-spec-v3 §2.1, §2.2, §6, App. A |
| `dir` | microdesc consensus and microdescriptor parsing, authority key certificates, consensus signature verification, built-in authority and fallback lists | dir-spec §3.1, §3.3, §3.4.1, §3.9.2 |
| `cert` | Ed25519 certificates, RSA->Ed25519 cross-certificates, RSA identity certificates, CERTS cells, responder authentication | cert-spec §2; tor-spec §4.2 |
| `link` | TLS link handshake (VERSIONS, CERTS, AUTH_CHALLENGE, NETINFO) with identity pinning, circuit multiplexing over a channel | tor-spec §2, §4, §5.1.1 |
| `crypto/fast` | CREATE_FAST handshake, KDF-TOR | tor-spec §5.1.5, §5.2.1 |
| `circuit` | CREATE_FAST / CREATE2 / EXTEND2, relay cell crypto, BEGIN / BEGIN_DIR streams, authenticated circuit SENDMEs, stream flow control, RELAY_EARLY accounting | tor-spec §5, §6, §7 |
| `hs` | onion service descriptors (both layers, client auth), HSDir hash ring, introduction and rendezvous client | rend-spec-v3 §2–4 |
| `socks` | SOCKS5 front end with credential isolation and onion error codes | RFC 1928, RFC 1929; socks-extensions; prop 304 |
| `dirclient` | bootstrap from fallbacks over BEGIN_DIR, consensus + certificate download and verification, microdescriptor download | dir-spec §4, §5 |
| `path` | relay selection with consensus bandwidth weights, family and subnet rules, persistent guards (guard-spec) | path-spec §2.2; guard-spec |
| `gtor` (root) | `Client`: bootstrap, directory cache and refresh, circuit reuse and isolation, `Dial` | |
| `internal/testnet` | in-process relays and a signing authority: a whole private Tor network for tests | |

Verified against the spec's published test vectors: KDF-RFC5869 (proposal 216),
the full hs-ntor INTRODUCE1 / RENDEZVOUS exchange (rend-spec-v3 App. G.1), the
example onion addresses (rend-spec-v3 §6) and the time-period example (§2.2.1);
and against real network artifacts from a chutney test network: a relay's
CERTS cell certificates and a signed microdesc consensus with its authority
certificates (see [testdata-NOTICE.md](testdata-NOTICE.md)). Circuits and
streams are tested end to end over three in-process relays, including
multi-megabyte transfers in both directions that exercise authenticated
SENDMEs.

```sh
go test ./...
```

## Live check

On a machine with direct Internet access (a TLS-intercepting proxy breaks
Tor's link handshake):

```sh
go run ./cmd/gtor-check
```

It bootstraps from a random fallback directory, verifies the consensus,
downloads microdescriptors, builds a three-hop circuit and fetches
`https://check.torproject.org/api/ip` through the exit, printing each step.
The final line should show `"IsTor":true`.
