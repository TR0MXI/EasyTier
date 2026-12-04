//! 独立于接入协议的 VPN 入口运行时与宿主扩展接口。

mod runtime;

pub use runtime::{
    MAX_VPN_PORTAL_CLIENTS, PortalClientConfig, PortalClientConfigPlan, PortalClientInfoSnapshot,
    PortalClientState, PortalHost, PortalInfoSnapshot, PortalListener, PortalModule,
    PortalRuntimeConfig, PortalSession, validate_clients,
};
