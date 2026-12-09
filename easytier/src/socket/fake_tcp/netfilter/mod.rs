#[cfg(not(windows))]
pub mod pnet;

/// Capacity of the queue between a driver's raw reader thread and the async
/// stack. A 100 Mbps stream is about 9,000 packets/s; Wi-Fi releases tens of
/// milliseconds of backlog at once, and the queue must hold that burst while
/// the runtime drains it.
pub(crate) const DRIVER_QUEUE_LEN: usize = 16_384;

use std::{io, net::SocketAddr, sync::Arc};

/// Punch mode deliberately requires a driver with bidirectional handshake
/// capture and bounded cancellation. Legacy drivers retain their fallback.
///
/// Giga ships Windows and Linux only, so the macOS BPF punch driver is not
/// imported: macOS keeps ordinary FakeTCP and reports punching unsupported.
pub(super) fn create_punch_tun(
    interface_name: &str,
    remote: Option<SocketAddr>,
    local: SocketAddr,
) -> io::Result<Arc<dyn super::stack::Tun>> {
    cfg_select! {
        target_os = "linux" => {
            Ok(Arc::new(linux_bpf::LinuxBpfTun::new_punch(
                interface_name,
                remote,
                local,
            )?))
        }
        all(windows, any(target_arch = "x86_64", target_arch = "x86")) => {
            let _ = (interface_name, remote);
            Ok(Arc::new(windivert::WinDivertTun::new_punch(local)?))
        }
        _ => {
            let _ = (interface_name, remote, local);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FakeTCP punch raw driver is unavailable",
            ))
        }
    }
}

/// Keeps the host TCP stack from answering a punched flow's segments while the
/// returned guard lives. Only WinDivert can drop below the capture point; BPF
/// captures are copies, so other platforms return `None`.
pub(super) fn suppress_kernel_inbound(
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<Box<dyn Send + Sync>> {
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "x86")))]
    {
        match windivert::KernelInboundDrop::new(local, remote) {
            Ok(guard) => Some(Box::new(guard)),
            Err(error) => {
                tracing::warn!(%local, %remote, ?error, "FakeTCP kernel inbound drop unavailable");
                None
            }
        }
    }
    #[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "x86"))))]
    {
        let _ = (local, remote);
        None
    }
}

cfg_select! {
    target_os = "linux" => {
        pub mod linux_bpf;

        pub fn create_tun(
            interface_name: &str,
            src_addr: Option<SocketAddr>,
            dst_addr: SocketAddr,
        ) -> io::Result<Arc<dyn super::stack::Tun>> {
            match linux_bpf::LinuxBpfTun::new(interface_name, src_addr, dst_addr) {
                Ok(tun) => Ok(Arc::new(tun)),
                Err(e) => {
                    tracing::warn!(
                        ?e,
                        interface_name,
                        "LinuxBpfTun init failed, falling back to PnetTun"
                    );
                    Ok(Arc::new(pnet::PnetTun::new(
                        interface_name,
                        pnet::create_packet_filter(src_addr, dst_addr),
                    )?))
                }
            }
        }
    }

    all(target_os = "macos", not(feature = "macos-ne")) => {
        pub mod macos_bpf;

        pub fn create_tun(
            interface_name: &str,
            src_addr: Option<SocketAddr>,
            dst_addr: SocketAddr,
        ) -> io::Result<Arc<dyn super::stack::Tun>> {
            match macos_bpf::MacosBpfTun::new(interface_name, src_addr, dst_addr) {
                Ok(tun) => Ok(Arc::new(tun)),
                Err(e) => {
                    tracing::warn!(
                        ?e,
                        interface_name,
                        "MacosBpfTun init failed, falling back to PnetTun"
                    );
                    Ok(Arc::new(pnet::PnetTun::new(
                        interface_name,
                        pnet::create_packet_filter(src_addr, dst_addr),
                    )?))
                }
            }
        }
    }

    all(windows, any(target_arch = "x86_64", target_arch = "x86")) => {
        pub mod windivert;

        pub fn create_tun(
            interface_name: &str,
            src_addr: Option<SocketAddr>,
            dst_addr: SocketAddr,
        ) -> io::Result<Arc<dyn super::stack::Tun>> {
            let _ = interface_name;
            // WinDivert is the only Windows driver; the pcap-based fallback
            // would need Npcap's Packet.dll at runtime.
            Ok(Arc::new(windivert::WinDivertTun::new(src_addr, dst_addr)?))
        }
    }

    // Windows on other architectures (arm64): no WinDivert build, and pnet
    // is not compiled for Windows.
    windows => {
        pub fn create_tun(
            interface_name: &str,
            src_addr: Option<SocketAddr>,
            dst_addr: SocketAddr,
        ) -> io::Result<Arc<dyn super::stack::Tun>> {
            let _ = (interface_name, src_addr, dst_addr);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FakeTCP raw driver is unavailable on this platform",
            ))
        }
    }

    _ => {
        pub fn create_tun(
            interface_name: &str,
            src_addr: Option<SocketAddr>,
            dst_addr: SocketAddr,
        ) -> io::Result<Arc<dyn super::stack::Tun>> {
            Ok(Arc::new(pnet::PnetTun::new(
                interface_name,
                pnet::create_packet_filter(src_addr, dst_addr),
            )?))
        }
    }
}
