//! Linux and Android I/O: TUN device ([`tun`]), underlay UDP sockets ([`udp`]),
//! local address enumeration ([`localaddrs`]), and rtnetlink/ioctl helpers.

pub mod localaddrs;
pub(crate) mod netlink;
pub(crate) mod sys;
pub mod tun;
pub mod udp;

pub use sys::{Closed, Shutdown, closed_error, is_closed};
