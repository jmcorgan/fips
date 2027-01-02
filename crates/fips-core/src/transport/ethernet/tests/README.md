# crates/fips-core/src/transport/ethernet/tests

Unit tests for the files one level up. None needs a socket, and the
only clock is one that the test moves. Each file is attached
from the source file of its name with `#[path]`.

- `wire.rs`: the bytes of a data frame and of a beacon, written out by hand, and
  the beacons that are not read: cut short, of another type or version, or with a
  key that is no point. It also has `Beacon::sample`, from which the other files
  take their beacons.
- `frame.rs`: what each kind of frame is taken for, padded or not and with
  listening on or off; that no bytes make it panic or give a payload from outside
  the frame, for 20,000 random frames; which addresses may be sent to, and what is
  said of the others; and the MTU an interface leaves, down to the least one that
  is accepted.
- `neighbours.rs`: a neighbour comes out once, with its last beacon, in the order
  they were last heard; what happens at the cap of 1024; and when refusals are
  told.
- `loops.rs`: the pauses after failed reads and the fifth that gives the socket up;
  the times beacons are due, late ones included; the third failure that gives the
  socket up, of which the first beacon is no part; and what ends a streak.

A test outside `wire.rs` does not write a frame by hand.
