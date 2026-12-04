# gtor — a Tor client in pure Go

gtor is a from-scratch implementation of the Tor client protocol in Go, with
no C, no cgo and no dependency on the `tor` program. Its first user is Ares
(`darkintel` Tor confirmation), but it is a general library plus a SOCKS5
front end.

The source of truth is the Tor specification (`torspec`: tor-spec, dir-spec,
path-spec, guard-spec, rend-spec-v3, padding-spec). Every wire format and key
schedule in gtor cites the spec section it implements, and every place where
the spec publishes test vectors is covered by a test that uses them.

## Goal and honest bar

"As good as the official Tor client" means, for a client:

1. **Interoperable**: talks to real relays, directory authorities and v3
   onion services on the live network.
2. **Not distinguishable**: a relay or exit cannot tell gtor from Tor by its
   TLS handshake, cell sequence, padding, timing or path choice. This is the
   hardest part and where home-grown clients usually fail.
3. **Same path security**: guard selection and persistence (guard-spec),
   family and /16 restrictions, bandwidth-weighted selection, circuit
   isolation by destination.
4. **Robust**: survives relays dying, consensus changes, clock skew,
   hostile relays sending garbage, and resource exhaustion.

Where gtor can genuinely do better than C tor for Ares' use:

- Memory-safe Go, no shared global state, embeddable as a library: no
  separate process, no control port, no torrc.
- Built-in per-job circuit isolation and strict onion-only mode.
- Fully testable with in-process fake relays.

It will not claim parity until it passes the live conformance checks in M5.

## Milestones

| | Scope | Spec | Status |
|---|---|---|---|
| **M1 Foundations** | cell codec (fixed / variable, link v4+ circ IDs), relay cell codec, ntor (CREATE2) handshake, KDF-RFC5869, relay crypto layers (AES-128-CTR + running SHA-1 digests, recognized check), hs-ntor, v3 onion addresses, Ed25519 key blinding, time periods, subcredentials, microdesc consensus + microdescriptor parsing | tor-spec 3, 5.1.4, 5.2.2, 5.5, 6.1; rend-spec-v3 0.3, 2.1, 3.3.2, 6, App. A; dir-spec 3.4.1, 3.3 | done |
| M2 Link & directory | TLS link handshake (VERSIONS, CERTS with Ed25519/RSA cert chain verification, AUTH_CHALLENGE, NETINFO), channel multiplexing, fallback-dir bootstrap over CREATE_FAST + BEGIN_DIR, consensus signature verification against authority certs, microdescriptor download, `cmd/gtor-check`. Also pulled forward from M3: CREATE2/EXTEND2, relay streams, authenticated circuit SENDMEs and stream flow control. Left for M3: on-disk directory cache, consensus diffs | tor-spec 2, 4, 5, 6, 7; cert-spec; dir-spec 3, 4, 5 | done (live check pending) |
| M3 Paths & guards | path selection with bandwidth weights, families, guards (guard-spec), stream isolation, RESOLVE, congestion control (prop 324), timeouts, circuit build time learning, isolation | tor-spec 5, 6, 7; path-spec; guard-spec; prop 324 | done: path selection, guards, directory cache + refresh, circuit reuse and isolation, Client API. Later: congestion control, circuit build timeouts, RESOLVE |
| M4 Onion services (client) | HSDir hash ring, descriptor fetch, two-layer descriptor decryption, intro / rendezvous protocol with hs-ntor, client auth (optional), vanguards-lite | rend-spec-v3 2–4; prop 333 | done: HSDir ring with SRV selection, descriptor fetch and both layers (with client auth), INTRODUCE1 / RENDEZVOUS with hs-ntor, virtual hop, rendezvous circuit reuse, vanguards-lite, end-to-end test against an in-process onion service. Later: PoW (prop 327), onion service hosting |
| M5 Front end & parity | SOCKS5 (with isolation by credentials), Ares integration replacing the managed `tor` process, padding negotiation and connection padding, live conformance and fingerprint comparison against C tor | socks-extensions, padding-spec | done: SOCKS5 with credential isolation and prop 304 error codes, `cmd/gtor`, Ares runs gtor in process (tor program as fallback). Later: padding negotiation, live conformance and fingerprint comparison |

## Testing strategy

- **Spec test vectors**: HKDF-SHA256 (proposal 216), hs-ntor (rend-spec-v3
  App. G.1), onion address checksums (rend-spec-v3 §6 examples).
- **Two-sided tests**: every handshake is implemented for both client and
  server roles so a test can run both ends in-process.
- **Fake network**: from M2, an in-process test network of fake relays and
  an authority signing its own consensus, so circuits, streams and onion
  services are exercised end to end without the internet.
- **Live checks (M2+)**: a `cmd/gtor-check` tool the operator runs on a
  machine with Internet access to bootstrap, build circuits, fetch a clearnet
  page through an exit and fetch a known onion service, reporting each step.
  The development sandbox cannot reach the Tor network, so these run on the
  operator's machine.

## Safety rules for the code

- Constant-time comparisons for every MAC / digest check.
- All key material zeroed after use where Go allows it.
- No logging of addresses, onion names or payloads by default.
- Hostile-input parsing: every length is bounds-checked; fuzz targets for
  every parser.
