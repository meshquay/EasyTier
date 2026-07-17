use std::{
    io::{Error as IoError, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use pnet::packet::{
    Packet as _,
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    tcp::{TcpFlags, TcpPacket},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};

use crate::tunnel::packet_def::{PacketType, PeerManagerHeader};
use crate::{
    common::{acl_processor::PacketInfo, error::Result},
    gateway::tcp_proxy::{NatDstConnector, TcpProxy},
    peers::{NicPacketFilter, acl_filter::AclFilter},
    proto::acl::{Action, ChainType},
    tunnel::packet_def::ZCPacket,
};

#[derive(Clone)]
pub struct ProxyAclHandler {
    pub acl_filter: Arc<AclFilter>,
    pub packet_info: PacketInfo,
    pub chain_type: ChainType,
}

struct AclCheckedReader<'a, R> {
    inner: R,
    acl_handler: &'a ProxyAclHandler,
}

impl<R: AsyncRead + Unpin> AsyncRead for AclCheckedReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before_len = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                if filled.len() > before_len
                    && let Err(err) = self.acl_handler.handle_packet(&filled[before_len..])
                {
                    return Poll::Ready(Err(IoError::new(
                        ErrorKind::PermissionDenied,
                        err.to_string(),
                    )));
                }

                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl ProxyAclHandler {
    pub fn handle_packet(&self, buf: &[u8]) -> Result<()> {
        let mut packet_info = self.packet_info.clone();
        packet_info.packet_size = buf.len();
        let ret = self
            .acl_filter
            .get_processor()
            .process_packet(&packet_info, self.chain_type);
        self.acl_filter.handle_acl_result(
            &ret,
            &packet_info,
            self.chain_type,
            &self.acl_filter.get_processor(),
        );
        if !matches!(ret.action, Action::Allow) {
            return Err(anyhow::anyhow!("acl denied").into());
        }

        Ok(())
    }

    pub async fn copy_bidirection_with_acl(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        mut dst: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<()> {
        let (src_reader, src_writer) = tokio::io::split(src);
        let src_reader = AclCheckedReader {
            inner: src_reader,
            acl_handler: self,
        };
        let mut src = tokio::io::join(src_reader, src_writer);

        copy_bidirectional(&mut src, &mut dst).await?;
        Ok(())
    }
}

#[async_trait::async_trait]
pub(crate) trait TcpProxyForWrappedSrcTrait: Send + Sync + 'static {
    type Connector: NatDstConnector;
    fn get_tcp_proxy(&self) -> &Arc<TcpProxy<Self::Connector>>;
    fn mark_src_modified(hdr: &mut PeerManagerHeader) -> &mut PeerManagerHeader;
    async fn check_dst_allow_wrapped_input(&self, dst_ip: &Ipv4Addr) -> bool;
}

#[async_trait::async_trait]
impl<C: NatDstConnector, T: TcpProxyForWrappedSrcTrait<Connector = C>> NicPacketFilter for T {
    async fn try_process_packet_from_nic(&self, zc_packet: &mut ZCPacket) -> bool {
        let ret = self
            .get_tcp_proxy()
            .try_process_packet_from_nic(zc_packet)
            .await;
        if ret {
            return true;
        }

        let hdr = zc_packet.mut_peer_manager_header().unwrap();
        if hdr.packet_type != PacketType::Data as u8 {
            // already handled by other proxy
            return false;
        }

        let data = zc_packet.payload();
        let ip_packet = Ipv4Packet::new(data).unwrap();
        if ip_packet.get_version() != 4
            || ip_packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
        {
            return false;
        }

        // if no connection is established, only allow SYN packet
        let tcp_packet = TcpPacket::new(ip_packet.payload()).unwrap();
        let is_syn = tcp_packet.get_flags() & TcpFlags::SYN != 0
            && tcp_packet.get_flags() & TcpFlags::ACK == 0;
        if is_syn {
            // only check dst feature flag when SYN packet
            if !self
                .check_dst_allow_wrapped_input(&ip_packet.get_destination())
                .await
            {
                tracing::warn!(
                    "{:?} proxy src: dst {} not allow wrapped input",
                    self.get_tcp_proxy().get_transport_type(),
                    ip_packet.get_destination()
                );
                return false;
            }
        } else {
            // if not syn packet, only allow established connection
            if !self
                .get_tcp_proxy()
                .is_tcp_proxy_connection(SocketAddr::new(
                    IpAddr::V4(ip_packet.get_source()),
                    tcp_packet.get_source(),
                ))
            {
                return false;
            }
        }

        if let Some(my_ipv4) = self.get_tcp_proxy().get_global_ctx().get_ipv4() {
            // this is a net-to-net packet, only allow it when smoltcp is enabled
            // because the syn-ack packet will not be through and handled by the tun device when
            // the source ip is in the local network
            if ip_packet.get_source() != my_ipv4.address()
                && !self.get_tcp_proxy().is_smoltcp_enabled()
            {
                tracing::warn!(
                    "{:?} nat 2 nat packet, src: {} dst: {} not allow wrapped input",
                    self.get_tcp_proxy().get_transport_type(),
                    ip_packet.get_source(),
                    ip_packet.get_destination()
                );
                return false;
            }
        };

        let hdr = zc_packet.mut_peer_manager_header().unwrap();
        hdr.to_peer_id = self.get_tcp_proxy().get_my_peer_id().into();
        Self::mark_src_modified(hdr);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Cursor, ErrorKind},
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    use tokio::io::AsyncReadExt;

    use crate::{
        common::acl_processor::PacketInfo,
        proto::acl::{Acl, AclV1, Action, Chain, ChainType, Protocol},
    };

    use super::{AclCheckedReader, AclFilter, ProxyAclHandler};

    fn acl_with_default(chain_type: ChainType, action: Action) -> Acl {
        Acl {
            acl_v1: Some(AclV1 {
                chains: vec![Chain {
                    name: "stream_acl".to_string(),
                    chain_type: chain_type as i32,
                    enabled: true,
                    default_action: action as i32,
                    ..Default::default()
                }],
                group: None,
            }),
        }
    }

    fn proxy_acl_handler(default_action: Action) -> ProxyAclHandler {
        let acl_filter = Arc::new(AclFilter::new());
        acl_filter.reload_rules(Some(&acl_with_default(ChainType::Inbound, default_action)));

        ProxyAclHandler {
            acl_filter,
            packet_info: PacketInfo {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                src_port: Some(44444),
                dst_port: Some(443),
                protocol: Protocol::Tcp,
                packet_size: 0,
                src_groups: Arc::new(Vec::new()),
                dst_groups: Arc::new(Vec::new()),
            },
            chain_type: ChainType::Inbound,
        }
    }

    #[tokio::test]
    async fn acl_checked_reader_returns_permission_denied_when_stream_chunk_is_denied() {
        let handler = proxy_acl_handler(Action::Drop);
        let mut reader = AclCheckedReader {
            inner: Cursor::new(b"blocked".as_slice()),
            acl_handler: &handler,
        };
        let mut buf = [0u8; 16];

        let err = reader.read(&mut buf).await.unwrap_err();

        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn acl_checked_reader_allows_stream_chunk_when_acl_allows() {
        let handler = proxy_acl_handler(Action::Allow);
        let mut reader = AclCheckedReader {
            inner: Cursor::new(b"allowed".as_slice()),
            acl_handler: &handler,
        };
        let mut buf = [0u8; 16];

        let bytes_read = reader.read(&mut buf).await.unwrap();

        assert_eq!(bytes_read, b"allowed".len());
        assert_eq!(&buf[..bytes_read], b"allowed");
    }
}
