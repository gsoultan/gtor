# Third-party test vectors

Some files under `*/testdata/` and some byte strings in `*_test.go` files are
test vectors taken from the Arti project (https://gitlab.torproject.org/tpo/core/arti),
crates `tor-netdoc` and `tor-proto` 0.45.0, licensed MIT OR Apache-2.0,
Copyright (c) The Tor Project, Inc. They are used only as test inputs and are
not part of the gtor library.

- `dir/testdata/mdconsensus1.txt`, `dir/testdata/authcerts2.txt`: a microdesc
  consensus from a chutney test network and the matching authority certificates.
- `cert/certs_test.go`: CERTS cell certificates (types 2, 4, 5, 7) from a
  chutney network.
