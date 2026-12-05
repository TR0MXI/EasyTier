/// 可选宿主加密接口中 AES-128-GCM 的算法标识。
pub const AEAD_AES_128_GCM: u32 = 1;
/// 宿主 AEAD 接口中 AES-256-GCM 的算法编号。
pub const AEAD_AES_256_GCM: u32 = 2;
/// 宿主 AEAD 接口中 ChaCha20-Poly1305 的算法编号。
pub const AEAD_CHACHA20_POLY1305: u32 = 3;

/// 宿主未能验证 AEAD 记录。就地解密可能已改写缓冲区，因此收到此状态后须直接报告认证失败。
pub const HOST_CRYPTO_AUTH_FAILED: i32 = -10;

#[cfg(all(target_os = "wasi", feature = "wasi-crypto-offload"))]
mod backend;
#[cfg(all(target_os = "wasi", feature = "wasi-crypto-offload"))]
pub(super) use backend::WasiHostAead;
