# `crates/fips/src/node/runtime/tests/`

Unit tests for the files in `crates/fips/src/node/runtime/`, one file per source
file, each declared from its source file as a child module:

```rust
#[cfg(test)]
#[path = "tests/<file>.rs"]
mod tests;
```

so it keeps access to the source file's private items.

- `adopted.rs`: tests for `../adopted.rs`. A datagram of an unknown version names
  the traversed peer only from the traversed address and before a link to it; a
  link once noted keeps the refusal after it drops; a transport that nothing is
  on is given up only after the limit without a break; and a removed transport
  is no longer adopted and names no peer.
- `transports.rs`: tests for `../transports.rs`. Ids start at 1 and none is given
  twice; a transport is named once when it starts dropping and again only after
  a sample with no new drop; its drop sample stays when it is taken out, until
  it is forgotten, and so does the record of its adoption, until that is
  removed; and a watched socket stays watched when its transport goes, while one
  that has closed is forgotten.

These tests build one part alone, with no node and no socket. A test that needs
either goes in `crates/fips/src/node/tests/`: `bootstrap.rs` there checks what a
stop and a failed adoption leave.
`crates/fips/src/node/runtime/README.md` says what no test checks.
