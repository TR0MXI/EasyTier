use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
pub(crate) struct ProtectedTcpPortRegistry {
    ports: Mutex<HashMap<u16, usize>>,
}

impl ProtectedTcpPortRegistry {
    pub(crate) fn protect(self: &Arc<Self>, port: u16) -> ProtectedTcpPortLease {
        let mut ports = self.ports.lock().unwrap();
        *ports.entry(port).or_default() += 1;
        ProtectedTcpPortLease {
            registry: self.clone(),
            port,
        }
    }

    pub(crate) fn contains(&self, port: u16) -> bool {
        self.ports.lock().unwrap().contains_key(&port)
    }
}

/// 在作用域内保护已绑定 TCP 端口的租约。
pub struct ProtectedTcpPortLease {
    registry: Arc<ProtectedTcpPortRegistry>,
    port: u16,
}

impl Drop for ProtectedTcpPortLease {
    fn drop(&mut self) {
        let mut ports = self.registry.ports.lock().unwrap();
        let ref_count = ports
            .get_mut(&self.port)
            .expect("protected TCP port lease must have a registry entry");
        *ref_count -= 1;
        if *ref_count == 0 {
            ports.remove(&self.port);
        }
    }
}
