//! Relay control body (inner type `0x03`): 16-byte VPN address
//! ([`wire::put_vpn_addr`]) of a peer the relay cannot currently reach.

use std::net::IpAddr;

use crate::wire;

pub fn encode_relay_control(peer: IpAddr) -> Vec<u8> {
    wire::put_vpn_addr(peer).to_vec()
}

pub fn decode_relay_control(b: &[u8]) -> Option<IpAddr> {
    wire::get_vpn_addr(b)
}
