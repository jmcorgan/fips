# Push Network Changes from an Embedder

Have an app that embeds the `fips` library tell its node when the
phone's network moves, so the node repairs its links at once and not
at its next poll. Do this on Android, where the system refuses an app
the kernel events the node would listen to, and on iOS, where the node
should not count on getting them.

You need an app that already builds and runs a `Node`. What the node
does with the news is explained in
[fips-network-change.md](../design/fips-network-change.md).

## Step 1: Keep the node's trigger

`Node::netmon_trigger()` returns a handle whose `poke()` makes the
node look at its network now. Take it before the receive loop starts,
because the loop borrows the node for as long as it runs. Keep it
where the platform's callback can reach it:

```rust
use std::sync::Mutex;

use fips::{NetmonTrigger, Node};

static TRIGGER: Mutex<Option<NetmonTrigger>> = Mutex::new(None);

/// Keep the trigger of a node just built, in place of an older node's.
pub fn keep_trigger(node: &Node) {
    if let Ok(mut slot) = TRIGGER.lock() {
        *slot = Some(node.netmon_trigger());
    }
}

/// The network moved: have the node look now.
fn network_changed() {
    if let Ok(slot) = TRIGGER.lock() {
        if let Some(trigger) = slot.as_ref() {
            trigger.poke();
        }
    }
}
```

Call `keep_trigger` each time the app builds a node:

```rust
let mut node = Node::new(config)?;
keep_trigger(&node);
node.start().await?;
node.run_rx_loop_with_shutdown(stop).await?;
node.finish_shutdown().await;
```

The handle works from any thread and across a stop and a new start of
the same node. A node built anew has a new trigger, and the old
handle no longer wakes anything.

Leave `node.netmon.enabled` at its default, `true`. With it off no
detector runs and a poke does nothing.

## Step 2: Call it from the platform

`poke()` carries no information. The callback says only that something
moved, and the node works out what, so there is nothing to pass across
the language boundary.

### Android

Export a function for the Kotlin side:

```rust
use std::ffi::c_void;

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_example_mesh_Mesh_networkChanged(
    _env: *mut c_void,
    _this: *mut c_void,
) {
    network_changed();
}
```

Then register for the default network. This needs API level 24 and
the `ACCESS_NETWORK_STATE` permission:

```kotlin
package com.example.mesh

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network

object Mesh {
    init { System.loadLibrary("mesh") }

    external fun networkChanged()
}

class NetworkWatcher(private val manager: ConnectivityManager) :
    ConnectivityManager.NetworkCallback() {

    fun start() = manager.registerDefaultNetworkCallback(this)

    fun stop() = manager.unregisterNetworkCallback(this)

    override fun onAvailable(network: Network) = Mesh.networkChanged()

    override fun onLost(network: Network) = Mesh.networkChanged()

    override fun onLinkPropertiesChanged(
        network: Network,
        properties: LinkProperties,
    ) = Mesh.networkChanged()
}
```

Do not override `onCapabilitiesChanged`. On cellular it fires every
few seconds with signal and bandwidth estimates, and each poke costs
the node at least one look at every peer.

When the app is itself a VPN that applies to its own traffic, its
default network can be that VPN, which does not move when the phone
changes network. Register for the networks underneath instead, with
`registerNetworkCallback` and a request that has the
`NET_CAPABILITY_INTERNET` and `NET_CAPABILITY_NOT_VPN` capabilities.

### iOS

Export a C function, and declare it in the app's bridging header as
`void mesh_network_changed(void);`:

```rust
#[unsafe(no_mangle)]
pub extern "C" fn mesh_network_changed() {
    network_changed();
}
```

Call it from a path monitor, and keep the monitor for as long as the
node runs:

```swift
import Network

let monitor = NWPathMonitor()
monitor.pathUpdateHandler = { _ in mesh_network_changed() }
monitor.start(queue: DispatchQueue(label: "mesh.network"))
```

## Step 3: Check that the push is what woke it

With the default 5-second poll, a change is noticed soon enough either
way. For a test build, make the poll slow so that only the push can be
quick. Set it before the config goes to `Node::new`:

```rust
config.node.netmon.poll_interval_secs = 60;
```

1. Connect to a peer over UDP.
2. Wait for more than a minute. The node compares each look with the
   one before, so it has to have looked at this peer once before a
   move can show.
3. Switch the phone from Wi-Fi to cellular.

About a second after the phone has moved, the node logs, on one line:

```text
INFO fips::node::handlers::netmon: Transport medium changed;
  rebinding sends and re-pinning peers generation=1
  change=1/1 peers: 633a2b26... 192.168.1.23 -> 10.112.4.9
  peers=1 moved=1 sockets_rebound=0 heartbeated=1
```

`sockets_rebound` is 0 on Android and iOS, where the node keeps no
socket per peer. `heartbeated` is the part that matters there: the
peer now knows the new address.

If the line comes many seconds later, or not at all:

- The peer connected after the node's last look. The switch was then
  the first look at it, and only recorded where it stands. Wait more
  than a minute and switch again.
- The callback did not reach the node. Log in `network_changed`, and
  check that `keep_trigger` ran for the node that is running.
- No peer moved. The node reports only a peer with a numeric IP
  address whose local address changed, so a node with no peers logs
  nothing.

The warning `Kernel medium-change events unavailable; falling back to
polling` at start is expected on Android and can appear on iOS too. It
is the refusal this guide works around. If it does not appear, kernel
events wake the node as well, and this test cannot tell them from your
push.

Put the poll interval back when the test is done. It is the backstop
for a callback that does not arrive.

## See also

- [Medium-Change Detection](../reference/configuration.md#medium-change-detection-nodenetmon):
  the settings, and what counts as a change
- [migrate-an-embedder-to-v0.6.md](migrate-an-embedder-to-v0.6.md#new-for-embedders):
  what else v0.6 adds for embedders
