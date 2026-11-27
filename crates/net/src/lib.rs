//! Tunnel runtime and Linux/Android platform I/O for a clawbula node.
//!
//! Manages the TUN device, underlay UDP sockets, kernel routes, overlay DNS
//! server, config reloads, and status snapshots ([`runtime::Instance`]).
//! Config parsing happens in the caller. Platform I/O in [`linux`] uses
//! blocking calls on OS threads and returns [`linux::closed_error`] after
//! shutdown.

pub mod linux;
pub mod logging;
pub mod runtime;

pub use runtime::{
    DNS_TAP_ADDRS, DnsTap, Instance, Protect, ReloadError, StartError, StartOptions, Status,
    StatusSource, TunSource,
};
