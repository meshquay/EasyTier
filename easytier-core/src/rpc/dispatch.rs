//! Transport-neutral dispatch for one decoded RPC request.

use bytes::Bytes;
use std::time::Duration;

use crate::{
    foundation::time::timeout,
    proto::{
        common::{RpcDescriptor, RpcRequest, TunnelInfo},
        rpc_types::{
            controller::{BaseController, Controller as _},
            error::Result,
        },
    },
    rpc::service_registry::ServiceRegistry,
};

pub(crate) async fn dispatch_request(
    registry: &ServiceRegistry,
    descriptor: RpcDescriptor,
    request: RpcRequest,
    tunnel_info: Option<TunnelInfo>,
    from_peer_id: u32,
    to_peer_id: u32,
    // Giga (ft3d): the sender the transport proved, if any.
    authenticated_peer_id: Option<u32>,
) -> Result<Bytes> {
    let raw_request = Bytes::from(request.request);
    let mut controller =
        new_controller(&raw_request, tunnel_info, Some((from_peer_id, to_peer_id)));
    controller.set_authenticated_peer_id(authenticated_peer_id);
    call_with_controller(
        registry,
        descriptor,
        raw_request,
        Some(Duration::from_millis(request.timeout_ms as u64)),
        controller,
    )
    .await
}

// Only the management operation path calls this; `dispatch_request` builds
// its own controller so it can add the authenticated sender.
#[cfg(all(feature = "management-rpc", any(test, target_os = "wasi")))]
pub(crate) async fn dispatch_payload(
    registry: &ServiceRegistry,
    descriptor: RpcDescriptor,
    raw_request: Bytes,
    timeout_duration: Option<Duration>,
    tunnel_info: Option<TunnelInfo>,
    // (from, to) peer ids of the RPC packet; `None` for local callers.
    peer_ids: Option<(u32, u32)>,
) -> Result<Bytes> {
    let controller = new_controller(&raw_request, tunnel_info, peer_ids);
    call_with_controller(
        registry,
        descriptor,
        raw_request,
        timeout_duration,
        controller,
    )
    .await
}

fn new_controller(
    raw_request: &Bytes,
    tunnel_info: Option<TunnelInfo>,
    peer_ids: Option<(u32, u32)>,
) -> BaseController {
    let mut controller = BaseController::default();
    controller.set_raw_input(raw_request.clone());
    controller.set_tunnel_info(tunnel_info);
    if let Some((from_peer_id, to_peer_id)) = peer_ids {
        controller.set_peer_ids(from_peer_id, to_peer_id);
    }
    controller
}

async fn call_with_controller(
    registry: &ServiceRegistry,
    descriptor: RpcDescriptor,
    raw_request: Bytes,
    timeout_duration: Option<Duration>,
    controller: BaseController,
) -> Result<Bytes> {
    let call = registry.call_method(descriptor, controller.clone(), raw_request);
    let response = match timeout_duration {
        Some(duration) => timeout(duration, call).await??,
        None => call.await?,
    };
    Ok(controller.get_raw_output().unwrap_or(response))
}
