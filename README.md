# gtor

A Tor client written from scratch in pure Go, built to the Tor specification.
No C, no cgo, no `tor` binary.

Status: **M1 (foundations) in progress**. Not yet able to connect to the
network. See [PLAN.md](PLAN.md) for milestones and the test strategy.

| Package | What it implements | Spec |
|---|---|---|
| `cell` | link cells (fixed / variable, v4+ circuit IDs), VERSIONS, CREATE2 / CREATED2, relay cell bodies | tor-spec §3, §4.1, §5.1, §6.1 |
| `crypto/ntor` | ntor handshake (client and server), KDF-RFC5869, circuit key expansion | tor-spec §5.1.4, §5.2.2 |
| `crypto/hsntor` | onion-service ntor (INTRODUCE / RENDEZVOUS), rendezvous key expansion | rend-spec-v3 §3.3.2, §4.2.1 |
| `crypto/relaycrypto` | onion encryption, recognized + running digest, AES-128/SHA-1 and AES-256/SHA3-256 hops | tor-spec §5.5, §6.1 |
| `onion` | v3 addresses, time periods, Ed25519 key blinding, subcredentials, HSDir indices | rend-spec-v3 §2.1, §2.2, §6, App. A |
| `dir` | microdesc consensus and microdescriptor parsing | dir-spec §3.3, §3.4.1, §3.9.2 |

Verified against the spec's published test vectors: KDF-RFC5869 (proposal 216),
the full hs-ntor INTRODUCE1 / RENDEZVOUS exchange (rend-spec-v3 App. G.1), the
example onion addresses (rend-spec-v3 §6) and the time-period example (§2.2.1).

```sh
go test ./...
```
