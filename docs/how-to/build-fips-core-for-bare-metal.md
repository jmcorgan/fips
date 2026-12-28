# Build fips-core for Bare Metal

Add the `fips-core` crate to firmware for a microcontroller, give it
the chip's random generator and clock, and run a FIPS link handshake
as a check. You need a `no_std` firmware project that already builds
for your target and has a global allocator, and Rust 1.94.1 or later,
the version the project builds with.

This gives your firmware FIPS identities, wire formats, Noise
sessions and protocol state machines. It does not give you a node:
the code that drives them as one needs an operating system. See
[fips-core.md](../design/fips-core.md) for what the crate holds and
which parts of it stay stable.

The project builds the crate for `thumbv7em-none-eabihf` (Cortex-M4F)
and `riscv32imac-unknown-none-elf` on every push. Those are the
targets this guide is written for. A target without atomic
compare-and-swap, such as `thumbv6m-none-eabi` (Cortex-M0), cannot
build it, because the crate uses `alloc::sync::Arc`.

## Step 1: Install the tools

The signing library, `secp256k1`, is C, so the build needs a C
compiler and an archiver for the target. `clang` and `llvm-ar` serve
every target. On Debian or Ubuntu:

```sh
rustup target add thumbv7em-none-eabihf
sudo apt-get install clang llvm
```

Name them for your target in the firmware's `.cargo/config.toml`, with
the target's dashes written as underscores:

```toml
[build]
target = "thumbv7em-none-eabihf"

[env]
CC_thumbv7em_none_eabihf = "clang"
AR_thumbv7em_none_eabihf = "llvm-ar"
```

## Step 2: Add the dependency

```toml
[dependencies]
fips-core = "1.0"
```

Until 1.0 is released, use the `next` branch instead. The 0.x releases
have another handshake, which the code in Step 4 does not fit:

```toml
[dependencies]
fips-core = { git = "https://github.com/jmcorgan/fips", branch = "next" }
```

Add no features. In particular leave `ring` off, since it does not
build for these targets. Do not add `fips-mesh`: it needs the standard
library, and it turns `ring` on.

The firmware also needs room for the signing library's tables, which
take about 1 MB of flash. If the chip does not have that, turn on the
library's low-memory build. It cuts the tables to about 32 KB and makes
checking a signature slower:

```toml
[dependencies.secp256k1]
version = "0.30"
default-features = false
features = ["lowmemory"]
```

## Step 3: Supply random bytes and time

The core has no random source and no clock. Give it yours. Here
`board::random` and `board::millis` stand for your board's own
functions:

```rust
use core::time::Duration;

use fips_core::entropy::EntropySource;
use fips_core::time::{Clock, Instant};

/// The chip's random generator.
pub struct Rng;

impl EntropySource for Rng {
    fn fill(dest: &mut [u8]) {
        board::random(dest);
    }
}

/// Milliseconds since boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ms(u64);

impl Instant for Ms {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_millis(self.0.saturating_sub(earlier.0))
    }

    fn checked_add(self, d: Duration) -> Option<Self> {
        let ms = u64::try_from(d.as_millis()).ok()?;
        self.0.checked_add(ms).map(Self)
    }

    fn checked_sub(self, d: Duration) -> Option<Self> {
        let ms = u64::try_from(d.as_millis()).ok()?;
        self.0.checked_sub(ms).map(Self)
    }
}

/// The board's clock.
pub struct Uptime;

impl Clock for Uptime {
    type Instant = Ms;

    fn now(&self) -> Ms {
        Ms(board::millis())
    }
}
```

**Use a hardware random generator, or a cryptographic generator seeded
from one.** Private keys are made from these bytes, and a predictable
source makes predictable keys. `fill` has no way to report a failure,
so it must not return until every byte is random.

The clock must never go backwards. The identities and handshakes below
do not use it. The parts of the core that measure time do.

## Step 4: Run a handshake

Seed the signing library once at start, before anything makes or uses
a key:

```rust
use fips_core::entropy::EntropySource;
use fips_core::identity::{Identity, init_secp};
use fips_core::noise::{HandshakeState, NoiseError};

pub fn seed() {
    let mut seed = [0u8; 32];
    Rng::fill(&mut seed);
    assert!(init_secp(&seed), "used before it was seeded");
}
```

Then make two identities and run the link handshake between them in
memory. It uses the random source, the allocator, the signing library
and the cipher, so a run that returns `Ok` shows that all four work on
the chip:

```rust
pub fn handshake() -> Result<(), NoiseError> {
    let a = Identity::<Rng>::generate();
    let b = Identity::<Rng>::generate();
    let mut i = HandshakeState::<Rng>::new_initiator(a.keypair());
    let mut r = HandshakeState::<Rng>::new_responder(b.keypair());
    i.set_local_epoch([1; 8]);
    r.set_local_epoch([2; 8]);

    let msg1 = i.write_message_1()?;
    r.read_message_1(&msg1)?;
    let msg2 = r.write_message_2()?;
    i.read_message_2(&msg2)?;
    let msg3 = i.write_message_3()?;
    r.read_message_3(&msg3)?;

    // Neither side named the other beforehand, so check whom each found.
    assert_eq!(i.remote_static(), Some(&b.pubkey_full()));
    assert_eq!(r.remote_static(), Some(&a.pubkey_full()));

    let _link = (i.into_session()?, r.into_session()?);
    Ok(())
}
```

In real use the two sides are on different devices, and each side's
epoch is 8 random bytes made once at start.

## Step 5: Build

```sh
cargo build --release
```

The warning `'string.h' file not found` from the `secp256k1-sys` build
script is expected: the script tries again with headers of its own.

If the build fails:

| Error | Cause |
| --- | --- |
| ``can't find crate for `std` `` | A dependency turned on a `std` feature |
| ``can't find crate for `core` `` | The target is not installed; see Step 1 |
| `ring` fails to compile | Something turned on the `ring` feature |

To find which dependency asked for a feature:

```sh
cargo tree -e features -i secp256k1
```

## See also

- [fips-core on docs.rs](https://docs.rs/fips-core): the API
- [Time Sources](../design/fips-architecture.md#time-sources): which
  clock the daemon uses for what
