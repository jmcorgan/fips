# The fips-core Crate

FIPS is published as two Rust crates. `fips-core` decides what a node
does: it holds the protocol. `fips-mesh` does it: it holds the daemon,
the transports, the TUN and the tools, and the `fips` library that
apps embed. This document explains why they are apart, how the core
works without doing any I/O, and which parts of it another project can
build on.

The core's API is documented on
[docs.rs](https://docs.rs/fips-core). To build it for a
microcontroller, see
[build-fips-core-for-bare-metal.md](../how-to/build-fips-core-for-bare-metal.md).

## What is on each side

| `fips-core` | `fips-mesh` |
| --- | --- |
| Identities, addresses and their encodings | Key files |
| Wire formats, for encoding and decoding | Sockets, radios and the TUN |
| Noise handshakes and sessions | Worker threads |
| The state machines of every layer | The loop and timers that drive them |
| Limits, caches and statistics | Configuration, logs, control socket |
| What the stream transports decide without a socket: frame ends, caps, deadlines, which connections there are | The transports |

The rule is whether the behaviour is the same on every target. A
protocol decision is, so it belongs in the core. Opening a socket is
not.

The goal is one implementation of the protocol that runs unchanged in
a Linux daemon, an Android app and a microcontroller. The core is a
part of that, not a node. The code that drives it as a whole node is
in `fips-mesh`, which needs an operating system, so a bare-metal node
would need a driver of its own. FIPS does not run on a
microcontroller today.

## Decisions without I/O

The core is `no_std`: it does not use Rust's standard library, only
memory allocation. It therefore has no sockets, no threads, no clock
and no async runtime to call, and it is written so as not to need
them. A caller hands it an input, such as bytes that arrived or a
deadline that passed, together with the current time. The core returns
what should happen next: bytes to send, a session to close, a time to
be called again. The caller does those things. This style is called
sans-IO.

What it gives:

- **It can be tested without a network.** A test sets the time by passing a
  number and loses a packet by not delivering it. Handshakes that
  cross, or a rekey that loses its last message, can be tried in many
  orders in memory, with no waiting.
- **Every host makes the same decisions.** The daemon on Linux and an
  app on Android run the same code for them. A platform can differ
  only in how it carries out the result.
- **The host keeps control.** The core starts nothing and waits for
  nothing. When to run it, and on which thread, is the host's choice.

It has a cost. The host has to carry out everything the core asks for,
in the order asked, and has to call it when a deadline comes. The core
cannot notice that it was not called.

The core does not log either. It returns what happened, and the host
decides whether that is worth a log line.

## What the host supplies

Two things the core cannot make for itself come in through traits:

- **Random bytes**, through `EntropySource`. Private keys come from
  them, so the source has to be cryptographically secure.
- **Time**, through `Clock` and `Instant` in `fips_core::time`. The
  core takes the time as an argument and never reads the clock itself.
  The traits exist so that a host can use its own clock's type for it.
  [Time Sources](fips-architecture.md#time-sources) says which clock
  the daemon uses.

There is no trait for sending or receiving. The host sends the bytes
it is handed, by whatever means it has.

The host also seeds the signing library once at start, by passing 32
random bytes to `fips_core::identity::init_secp`. The seed protects
secret keys against timing and power measurements. It does not change
any key or signature.

## Two implementations of one cipher

FIPS encrypts with ChaCha20-Poly1305, and the core can use either of
two implementations. The `ring` feature selects the `ring` crate,
whose assembly is faster and which does not build for bare-metal
targets. Without the feature the core uses RustCrypto's
`chacha20poly1305`, which builds for any target. The result is the
same either way, so nodes built differently work together.

`fips-mesh` turns `ring` on. Cargo combines the features that
different crates ask for in one build, so any project that has
`fips-mesh` in its build gets `ring` as well. The type behind
`noise::aead::AeadKey` changes with it. Code that should build both
ways must not name the type it stands for.

## What stays stable

The public items fall in two tiers.

**The stable tier** is what the documentation shows: identifiers, wire
formats, protocol constants, and the state and decisions that a host
reads and calls. The crate's semver promise covers it. A
program that needs FIPS identities, addresses or messages without the
daemon can build on this tier alone.

**Everything else that is public** can change or go in any release:

- Items marked `#[doc(hidden)]`. These are machinery that a driver has
  to step, such as rekeying, path selection and lookups. The compiler
  lets any crate use them, but the documentation does not show them.
- Items behind the `test-hooks` feature, which exists for the
  project's own tests.

The line is there because the two parts age differently. A wire format
is fixed by the protocol, since other nodes depend on it, so promising
it costs little. The shape of the state machines may still change, and
a promise there would freeze it or force a breaking release for each
change. They are public at all because `fips-mesh` is a separate crate
and has to reach them.

So `fips-mesh` requires exactly its own version of `fips-core`, and
the two are released together. A project that uses hidden items should
pin the exact version too, and expect to change with each release.

The [Stability](../../crates/fips-core/README.md#stability) section of
the crate's README lists what is hidden. The first version of this
crate is 0.6.0. Lower versions on crates.io come from another code
base and are not compatible with it.

## Which crate to use

- **To put a node in an app**: `fips-mesh`. It includes the core as
  `fips::fips_core`, so no second dependency is needed.
- **To work with identities, addresses or messages**: `fips-core`
  alone, on its stable tier.
- **To drive the protocol over your own I/O**: `fips-core`, pinned to
  an exact version, since a driver needs the hidden tier.
