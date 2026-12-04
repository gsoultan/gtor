# Third-party test vectors

Some files under `*/testdata/` and some byte strings in `*_test.go` files are
test vectors taken from the Arti project (https://gitlab.torproject.org/tpo/core/arti),
crates `tor-netdoc` and `tor-proto` 0.45.0, licensed MIT OR Apache-2.0,
Copyright (c) The Tor Project, Inc. They are used only as test inputs and are
not part of the gtor library.

- `dir/testdata/microdesc2.txt`: microdescriptors.
- `hs/testdata/hsdesc1.txt`, `hs/testdata/hsdesc2.txt`: onion service descriptors (the second uses client authorization) with their blinded keys, subcredentials and client key.
- `dir/testdata/mdconsensus1.txt`, `dir/testdata/authcerts2.txt`: a microdesc
  consensus from a chutney test network and the matching authority certificates.
- `cert/certs_test.go`: CERTS cell certificates (types 2, 4, 5, 7) from a
  chutney network.

# Built-in network data

`dir/authorities.go` (authority v3 identities and addresses) and
`dir/fallbacks_gen.go` (the fallback directory list) are public network
data as shipped by Arti `tor-dircommon` 0.45.0 (MIT OR Apache-2.0), which
mirrors the lists in C tor. Refresh them when Tor publishes new lists.
