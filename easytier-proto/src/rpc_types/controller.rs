use std::sync::{Arc, Mutex};

use bytes::Bytes;

use crate::proto::common::TunnelInfo;

// Controller must impl clone and all cloned controllers share the same data
pub trait Controller: Send + Sync + Clone + 'static {
    fn timeout_ms(&self) -> i32 {
        5000
    }

    fn set_timeout_ms(&mut self, _timeout_ms: i32) {}

    fn set_trace_id(&mut self, _trace_id: i32) {}

    fn trace_id(&self) -> i32 {
        0
    }

    fn set_raw_input(&mut self, _raw_input: Bytes) {}
    fn get_raw_input(&self) -> Option<Bytes> {
        None
    }

    fn set_tunnel_info(&mut self, _tunnel_info: Option<TunnelInfo>) {}
    fn get_tunnel_info(&self) -> Option<&TunnelInfo> {
        None
    }

    fn set_raw_output(&mut self, _raw_output: Bytes) {}
    fn get_raw_output(&self) -> Option<Bytes> {
        None
    }

    /// Server side: record which peer sent the request and which peer it was
    /// addressed to, as carried by the RPC packet.
    fn set_peer_ids(&mut self, _from_peer: u32, _to_peer: u32) {}
    /// Server side: the peer the request came from, or `None` when the request
    /// did not arrive over the peer RPC transport (local management, tests).
    /// Checks that need a remote identity must treat `None` as "deny".
    fn source_peer_id(&self) -> Option<u32> {
        None
    }
    fn destination_peer_id(&self) -> Option<u32> {
        None
    }
}

#[derive(Debug)]
pub struct BaseControllerRawData {
    pub raw_input: Option<Bytes>,
    pub raw_output: Option<Bytes>,
}

#[derive(Debug, Clone)]
pub struct BaseController {
    pub timeout_ms: i32,
    pub trace_id: i32,
    pub raw_data: Arc<Mutex<BaseControllerRawData>>,
    pub tunnel_info: Option<TunnelInfo>,
    /// On the server side, the peer the request came from.
    pub from_peer_id: Option<u32>,
    /// On the server side, the peer the request was addressed to.
    pub to_peer_id: Option<u32>,
    /// On the server side, the peer the transport proved sent the request:
    /// the secure-mode link peer, or the peer whose end-to-end relay session
    /// decrypted it. `None` when nothing proved it (a relayed plaintext
    /// packet, a non-secure network, a local caller). Unlike
    /// `from_peer_id`, the sender cannot choose it.
    pub authenticated_peer_id: Option<u32>,
}

impl BaseController {
    pub fn set_peer_ids(&mut self, from_peer: u32, to_peer: u32) {
        self.from_peer_id = Some(from_peer);
        self.to_peer_id = Some(to_peer);
    }

    pub fn source_peer_id(&self) -> Option<u32> {
        self.from_peer_id
    }

    pub fn destination_peer_id(&self) -> Option<u32> {
        self.to_peer_id
    }

    pub fn set_authenticated_peer_id(&mut self, peer_id: Option<u32>) {
        self.authenticated_peer_id = peer_id;
    }

    /// The transport-authenticated sender, if any (see the field).
    pub fn authenticated_peer_id(&self) -> Option<u32> {
        self.authenticated_peer_id
    }
}

impl Controller for BaseController {
    fn timeout_ms(&self) -> i32 {
        self.timeout_ms
    }

    fn set_timeout_ms(&mut self, timeout_ms: i32) {
        self.timeout_ms = timeout_ms;
    }

    fn set_trace_id(&mut self, trace_id: i32) {
        self.trace_id = trace_id;
    }

    fn trace_id(&self) -> i32 {
        self.trace_id
    }

    fn set_raw_input(&mut self, raw_input: Bytes) {
        self.raw_data.lock().unwrap().raw_input = Some(raw_input);
    }

    fn get_raw_input(&self) -> Option<Bytes> {
        self.raw_data.lock().unwrap().raw_input.clone()
    }

    fn set_raw_output(&mut self, raw_output: Bytes) {
        self.raw_data.lock().unwrap().raw_output = Some(raw_output);
    }

    fn get_raw_output(&self) -> Option<Bytes> {
        self.raw_data.lock().unwrap().raw_output.clone()
    }

    fn get_tunnel_info(&self) -> Option<&TunnelInfo> {
        self.tunnel_info.as_ref()
    }

    fn set_tunnel_info(&mut self, tunnel_info: Option<TunnelInfo>) {
        self.tunnel_info = tunnel_info;
    }

    fn set_peer_ids(&mut self, from_peer: u32, to_peer: u32) {
        BaseController::set_peer_ids(self, from_peer, to_peer);
    }

    fn source_peer_id(&self) -> Option<u32> {
        BaseController::source_peer_id(self)
    }

    fn destination_peer_id(&self) -> Option<u32> {
        BaseController::destination_peer_id(self)
    }
}

impl Default for BaseController {
    fn default() -> Self {
        Self {
            timeout_ms: 5000,
            trace_id: 0,
            raw_data: Arc::new(Mutex::new(BaseControllerRawData {
                raw_input: None,
                raw_output: None,
            })),
            tunnel_info: None,
            from_peer_id: None,
            to_peer_id: None,
            authenticated_peer_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BaseController, Controller};

    #[test]
    fn base_controller_carries_rpc_peer_ids() {
        let mut ctrl = BaseController::default();
        assert_eq!(ctrl.source_peer_id(), None);
        assert_eq!(ctrl.destination_peer_id(), None);

        Controller::set_peer_ids(&mut ctrl, 10, 20);

        assert_eq!(Controller::source_peer_id(&ctrl), Some(10));
        assert_eq!(Controller::destination_peer_id(&ctrl), Some(20));
        assert_eq!(ctrl.from_peer_id, Some(10));
        assert_eq!(ctrl.to_peer_id, Some(20));
    }

    #[test]
    fn cloned_controller_keeps_rpc_peer_ids() {
        let mut ctrl = BaseController::default();
        ctrl.set_peer_ids(3, 4);
        let cloned = ctrl.clone();
        assert_eq!(cloned.source_peer_id(), Some(3));
        assert_eq!(cloned.destination_peer_id(), Some(4));
    }
}
