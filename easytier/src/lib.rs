use std::io;

use clap::Command;
use clap_complete::{Generator, Shell};

mod arch;
mod gateway;
mod host_runtime;
pub mod instance;
mod vpn_portal;

pub mod common;
#[cfg(feature = "management")]
pub mod core;
#[cfg(feature = "upnp")]
pub(crate) mod igd_next;
pub mod proto;
#[cfg(feature = "management-rpc")]
pub mod rpc_service;
#[cfg(feature = "management")]
pub mod service_manager;
pub(crate) mod socket;
pub mod socket_protector;
pub mod tunnel;
pub mod utils;
#[cfg(feature = "web-client")]
pub mod web_client;

#[cfg(test)]
mod tests;

pub const VERSION: &str = common::constants::EASYTIER_VERSION;

/// Sets how many copies (1-8) of every datagram this process sends over
/// punched FakeTCP connections, and the gap between copies. Applies to
/// connections punched after the call.
#[cfg(feature = "faketcp")]
pub fn set_faketcp_tx_redundancy(copies: u8, spacing: std::time::Duration) {
    socket::fake_tcp::set_tx_redundancy(copies, spacing);
}

/// Sets the peers this process reaches only through UDP punching: no TCP or
/// FakeTCP punch is started or answered with them, and UDP punching to them
/// starts without waiting for FakeTCP.
pub fn set_udp_only_peers(peers: std::collections::BTreeSet<u32>) {
    easytier_core::connectivity::hole_punch::set_udp_only_peers(peers);
}

/// Asks for `rounds` FakeTCP punch rounds, run at once, to a peer this process
/// already reaches directly. Each round that connects adds a direct
/// connection, on ports of its own and so possibly on another route.
pub fn request_extra_punches(peer_id: u32, rounds: u32) {
    easytier_core::connectivity::hole_punch::request_extra_punches(peer_id, rounds);
}

/// Whether requested extra punch rounds to the peer have not ended yet.
pub fn extra_punch_pending(peer_id: u32) -> bool {
    easytier_core::connectivity::hole_punch::extra_punch_pending(peer_id)
}
rust_i18n::i18n!("locales", fallback = "en");

#[derive(clap::ValueEnum, Debug, Clone, PartialEq)]
pub enum ShellType {
    Bash,
    Elvish,
    Fish,
    Powershell,
    Zsh,
    Nu,
}

impl ShellType {
    pub fn to_shell(&self) -> Option<Shell> {
        match self {
            ShellType::Bash => Some(Shell::Bash),
            ShellType::Elvish => Some(Shell::Elvish),
            ShellType::Fish => Some(Shell::Fish),
            ShellType::Powershell => Some(Shell::PowerShell),
            ShellType::Zsh => Some(Shell::Zsh),
            ShellType::Nu => None,
        }
    }
}

pub fn print_completions<G: Generator>(generator: G, cmd: &mut Command, bin_name: &str) {
    clap_complete::generate(generator, cmd, bin_name, &mut io::stdout());
}

pub fn print_nushell_completions(cmd: &mut Command, bin_name: &str) {
    clap_complete::generate(
        clap_complete_nushell::Nushell,
        cmd,
        bin_name,
        &mut io::stdout(),
    );
}
