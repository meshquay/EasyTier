use std::{
    io::{Error as IoError, ErrorKind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use easytier_proto::acl::{Action, ChainType};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};

use crate::peers::acl::{filter::AclFilter, processor::PacketInfo};

#[derive(Clone)]
pub struct ProxyAclHandler {
    pub acl_filter: Arc<AclFilter>,
    pub packet_info: PacketInfo,
    pub chain_type: ChainType,
}

/// Reader for the source side of a proxied stream that runs every received
/// chunk through the ACL and fails the read with `PermissionDenied` when the
/// ACL denies it, so the proxy stops forwarding instead of ignoring the result.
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
                    // Do not hand the denied bytes to the writer.
                    buf.set_filled(before_len);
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
    pub fn handle_packet(&self, buf: &[u8]) -> anyhow::Result<()> {
        self.handle_packet_size(buf.len())
    }

    pub fn handle_packet_size(&self, packet_size: usize) -> anyhow::Result<()> {
        let mut packet_info = self.packet_info.clone();
        packet_info.packet_size = packet_size;
        let processor = self.acl_filter.get_processor();
        let ret = processor.process_packet(&packet_info, self.chain_type);
        self.acl_filter
            .handle_acl_result(&ret, &packet_info, self.chain_type, &processor);
        if !matches!(ret.action, Action::Allow) {
            anyhow::bail!("acl denied");
        }

        Ok(())
    }

    pub async fn copy_bidirection_with_acl(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        mut dst: impl AsyncRead + AsyncWrite + Unpin,
    ) -> anyhow::Result<()> {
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

#[cfg(test)]
mod tests {
    use std::{
        io::{Cursor, ErrorKind},
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    use easytier_proto::acl::{Acl, AclV1, Action, Chain, ChainType, Protocol};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{AclCheckedReader, AclFilter, PacketInfo, ProxyAclHandler};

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

    // The upstream proxy ignored the per-chunk ACL result
    // (`let _ = self.handle_packet(buf)`), so a stream kept flowing after the
    // ACL changed to deny it. These tests drive the real copy loop.

    #[tokio::test]
    async fn copy_with_acl_stops_before_forwarding_a_denied_chunk() {
        let handler = proxy_acl_handler(Action::Drop);
        let (mut client, proxy_src) = tokio::io::duplex(64);
        let (proxy_dst, mut server) = tokio::io::duplex(64);
        client.write_all(b"blocked").await.unwrap();

        let err = handler
            .copy_bidirection_with_acl(proxy_src, proxy_dst)
            .await
            .unwrap_err();

        let io_error = err.downcast_ref::<std::io::Error>().expect("io error");
        assert_eq!(io_error.kind(), ErrorKind::PermissionDenied);
        let mut forwarded = Vec::new();
        server.read_to_end(&mut forwarded).await.unwrap();
        assert!(forwarded.is_empty(), "denied bytes reached the destination");
    }

    #[tokio::test]
    async fn copy_with_acl_stops_when_the_acl_changes_to_deny() {
        let handler = proxy_acl_handler(Action::Allow);
        let (mut client, proxy_src) = tokio::io::duplex(64);
        let (proxy_dst, mut server) = tokio::io::duplex(64);
        let copy = tokio::spawn({
            let handler = handler.clone();
            async move {
                handler
                    .copy_bidirection_with_acl(proxy_src, proxy_dst)
                    .await
            }
        });

        client.write_all(b"first").await.unwrap();
        let mut first = [0u8; 5];
        server.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");

        handler
            .acl_filter
            .reload_rules(Some(&acl_with_default(ChainType::Inbound, Action::Drop)));
        client.write_all(b"second").await.unwrap();

        let err = copy.await.unwrap().unwrap_err();
        let io_error = err.downcast_ref::<std::io::Error>().expect("io error");
        assert_eq!(io_error.kind(), ErrorKind::PermissionDenied);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "bytes sent after the deny were forwarded");
    }
}
