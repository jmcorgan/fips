//! Applying pool events.
//!
//! The resolver and the pool tick report each new and removed mapping as a
//! [`PoolEvent`] on a bounded channel that the gateway's main loop drains.
//! [`apply`] turns one event into a command for the NAT worker and a proxy
//! NDP change for [`Neighbours`]. Neither is waited for: the NAT worker runs
//! on a thread of its own and each proxy NDP change on a task of its own, so
//! the channel drains as fast as events arrive.
//!
//! A new mapping's event carries the flag the resolver waits on before it
//! answers with the address. The NAT worker tells the proxy NDP change when
//! the mapping's rules are in the kernel table; the change then adds the
//! proxy entry and sets the flag.

use super::nat::{NatCommand, NatDriver, NatError};
use super::net::Neighbours;
use super::pool::PoolEvent;

/// Apply one pool event: queue its NAT command, then its proxy NDP change.
///
/// Returns once both are queued. Fails only when the NAT worker has
/// stopped, in which case no proxy NDP change is queued.
pub async fn apply(
    event: PoolEvent,
    nat: &mut NatDriver,
    neighbours: &mut Neighbours,
) -> Result<(), NatError> {
    match event {
        PoolEvent::MappingCreated {
            virtual_ip,
            mesh_addr,
            ready,
        } => {
            let (applied, rules) = tokio::sync::oneshot::channel();
            nat.submit_acked(
                NatCommand::Add {
                    virtual_ip,
                    mesh_addr,
                },
                applied,
            )?;
            neighbours.add(virtual_ip, rules, ready);
        }
        PoolEvent::MappingRemoved {
            virtual_ip,
            mesh_addr,
        } => {
            nat.submit(NatCommand::Remove {
                virtual_ip,
                mesh_addr,
            })?;
            neighbours.remove(virtual_ip);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/events.rs"]
mod tests;
