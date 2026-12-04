//! 从 DNS 记录和 HTTP 响应选择下一跳组网端点。调用者负责网络上下文、超时和多跳追踪。
#![deny(missing_docs, clippy::too_many_arguments)]

mod dns;
mod http;

pub use dns::{SrvEndpoint, resolve_srv, resolve_txt};
pub use http::{HttpRequest, resolve_http};
