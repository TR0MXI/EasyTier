use crate::{config::EncryptionAlgorithm, packet::ZCPacket};
use std::{
    collections::hash_map::DefaultHasher,
    hash::Hasher,
    sync::{Arc, OnceLock},
};

#[cfg(feature = "aes-gcm")]
#[cfg_attr(
    any(feature = "openssl-crypto", feature = "ring-crypto"),
    allow(dead_code)
)]
pub mod aes_gcm;
#[cfg(feature = "chacha20")]
#[cfg_attr(
    any(feature = "openssl-crypto", feature = "ring-crypto"),
    allow(dead_code)
)]
pub mod chacha20;
#[cfg(all(feature = "openssl-crypto", any(not(feature = "ring-crypto"), test)))]
mod openssl;
#[cfg(feature = "ring-crypto")]
mod ring;

pub mod xor;

/// 隧道载荷加解密与算法校验错误。
// 禁用的后端与 AEAD 后端共用错误接口。
#[allow(dead_code)]
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// 数据包载荷长度不足以包含所需首部或认证尾。
    #[error("packet is too short. len: {0}")]
    PacketTooShort(usize),
    /// 解密或认证标签校验失败。
    #[error("decryption failed")]
    DecryptionFailed,
    /// 加密过程失败。
    #[error("encryption failed")]
    EncryptionFailed,
    /// 未知的加密算法名称。
    #[error("invalid encryption algorithm: {0}")]
    InvalidAlgorithm(String),
    /// 算法名称有效，但当前构建或宿主未提供该实现。
    #[error("encryption algorithm is unavailable in this build: {0}")]
    AlgorithmUnavailable(String),
}

/// 逐包载荷加解密器接口。
pub trait Encryptor: Send + Sync + 'static {
    /// 就地解密并验证数据包载荷。
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    /// 使用随机随机数就地加密数据包载荷。
    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    /// 使用可选指定随机数就地加密数据包载荷。
    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        _nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.encrypt(zc_packet)
    }
}

/// 宿主提供的 AEAD 加密器工厂，用于在 WASI 等宿主环境中卸载逐包加解密并保留软件回退。
pub trait HostAeadFactory: Send + Sync + 'static {
    /// 判断宿主工厂是否支持指定加密算法。
    fn supports(&self, algorithm: EncryptionAlgorithm) -> bool;

    /// 按算法与密钥构造宿主加密器；返回 `None` 时回退到内置软件后端。
    fn create_aead(
        &self,
        algorithm: EncryptionAlgorithm,
        key: &[u8],
        fallback: Arc<dyn Encryptor>,
    ) -> Option<Arc<dyn Encryptor>>;
}

static DEFAULT_HOST_AEAD_FACTORY: OnceLock<Arc<dyn HostAeadFactory>> = OnceLock::new();

/// 注册进程级默认宿主 AEAD 工厂（仅首次调用生效，返回是否注册成功）。
pub fn install_host_aead_factory(factory: Arc<dyn HostAeadFactory>) -> bool {
    DEFAULT_HOST_AEAD_FACTORY.set(factory).is_ok()
}

pub(crate) fn default_host_aead_factory() -> Option<&'static dyn HostAeadFactory> {
    DEFAULT_HOST_AEAD_FACTORY.get().map(Arc::as_ref)
}

#[cfg(any(
    feature = "aes-gcm",
    feature = "chacha20",
    feature = "openssl-crypto",
    feature = "ring-crypto"
))]
#[inline]
pub(super) fn aead_decrypt_packet(
    packet: &mut ZCPacket,
    open: impl FnOnce(&crate::packet::StandardAeadTail, &mut [u8], usize) -> Result<usize, Error>,
) -> Result<(), Error> {
    use crate::packet::StandardAeadTail;
    use zerocopy::FromBytes as _;

    let header = packet
        .peer_manager_header()
        .ok_or(Error::PacketTooShort(packet.buf_len()))?;
    if !header.is_encrypted() {
        return Ok(());
    }

    let payload_len = packet.payload().len();
    if payload_len < StandardAeadTail::SIZE {
        return Err(Error::PacketTooShort(payload_len));
    }

    let text_len = payload_len - StandardAeadTail::SIZE;
    let tail = StandardAeadTail::ref_from_suffix(packet.payload())
        .expect("payload length verified >= StandardAeadTail::SIZE")
        .1
        .clone();

    let written = open(&tail, packet.mut_payload(), text_len)?;

    packet
        .mut_peer_manager_header()
        .expect("peer manager header verified on entry")
        .set_encrypted(false);
    let old_len = packet.buf_len();
    packet
        .mut_inner()
        .truncate(old_len - (payload_len - written));
    Ok(())
}

#[cfg(any(
    feature = "aes-gcm",
    feature = "chacha20",
    feature = "openssl-crypto",
    feature = "ring-crypto"
))]
#[inline]
pub(super) fn aead_encrypt_packet(
    packet: &mut ZCPacket,
    nonce: Option<&[u8]>,
    seal: impl FnOnce(
        &[u8; crate::packet::StandardAeadTail::NONCE_SIZE],
        &mut [u8],
    ) -> Result<[u8; crate::packet::StandardAeadTail::TAG_SIZE], Error>,
) -> Result<(), Error> {
    use crate::packet::StandardAeadTail;
    use rand::Rng as _;
    use zerocopy::IntoBytes as _;

    let header = packet
        .peer_manager_header()
        .ok_or(Error::PacketTooShort(packet.buf_len()))?;
    if header.is_encrypted() {
        tracing::warn!(?packet, "packet is already encrypted");
        return Ok(());
    }

    let nonce_bytes = match nonce {
        Some(n) => <[u8; StandardAeadTail::NONCE_SIZE]>::try_from(n)
            .map_err(|_| Error::EncryptionFailed)?,
        None => {
            let mut n = [0u8; StandardAeadTail::NONCE_SIZE];
            rand::rng().fill_bytes(&mut n);
            n
        }
    };

    let tag = seal(&nonce_bytes, packet.mut_payload())?;
    let tail = StandardAeadTail {
        tag,
        nonce: nonce_bytes,
    };

    packet
        .mut_peer_manager_header()
        .expect("peer manager header verified on entry")
        .set_encrypted(true);
    packet.mut_inner().extend_from_slice(tail.as_bytes());
    Ok(())
}

pub struct NullCipher;

struct UnsupportedCipher {
    algorithm: String,
    unavailable: bool,
}

pub fn derive_key_128(secret: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key[0..8]);
    key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key);
    key
}

pub fn derive_key_256(secret: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    hasher.write(b"easytier-256bit-key");
    for i in 0..4 {
        let chunk_start = i * 8;
        let chunk_end = chunk_start + 8;
        hasher.write(&key[0..chunk_start]);
        hasher.write(&[i as u8]);
        key[chunk_start..chunk_end].copy_from_slice(&hasher.finish().to_be_bytes());
    }
    key
}

impl Encryptor for NullCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet
            .peer_manager_header()
            .ok_or(Error::PacketTooShort(zc_packet.buf_len()))?;
        if pm_header.is_encrypted() {
            Err(Error::DecryptionFailed)
        } else {
            Ok(())
        }
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Ok(())
    }
}

impl UnsupportedCipher {
    fn error(&self) -> Error {
        if self.unavailable {
            Error::AlgorithmUnavailable(self.algorithm.clone())
        } else {
            Error::InvalidAlgorithm(self.algorithm.clone())
        }
    }
}

impl Encryptor for UnsupportedCipher {
    fn decrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }
}

fn invalid_encryptor(algorithm: &str) -> Arc<dyn Encryptor> {
    Arc::new(UnsupportedCipher {
        algorithm: algorithm.to_owned(),
        unavailable: false,
    })
}

#[allow(dead_code)] // 精简构建中未启用的后端通过此函数返回错误。
fn unavailable_encryptor(algorithm: &str) -> Arc<dyn Encryptor> {
    Arc::new(UnsupportedCipher {
        algorithm: algorithm.to_owned(),
        unavailable: true,
    })
}

fn software_algorithm_is_available(algorithm: EncryptionAlgorithm) -> bool {
    match algorithm {
        EncryptionAlgorithm::Xor => true,
        EncryptionAlgorithm::AesGcm | EncryptionAlgorithm::Aes256Gcm => cfg!(any(
            feature = "aes-gcm",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )),
        EncryptionAlgorithm::ChaCha20 => cfg!(any(
            feature = "chacha20",
            feature = "openssl-crypto",
            feature = "ring-crypto"
        )),
    }
}

pub(crate) fn algorithm_is_available_with_factory(
    algorithm: EncryptionAlgorithm,
    factory: Option<&dyn HostAeadFactory>,
) -> bool {
    let factory =
        factory.or_else(|| default_host_aead_factory().map(|f| f as &dyn HostAeadFactory));
    software_algorithm_is_available(algorithm)
        || (is_aead_algorithm(algorithm) && factory.is_some_and(|f| f.supports(algorithm)))
}

pub(crate) fn algorithm_is_available(algorithm: EncryptionAlgorithm) -> bool {
    algorithm_is_available_with_factory(algorithm, None)
}

fn is_aead_algorithm(algorithm: EncryptionAlgorithm) -> bool {
    matches!(
        algorithm,
        EncryptionAlgorithm::AesGcm
            | EncryptionAlgorithm::Aes256Gcm
            | EncryptionAlgorithm::ChaCha20
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AeadBackend {
    #[cfg(feature = "ring-crypto")]
    Ring,
    #[cfg(all(not(feature = "ring-crypto"), feature = "openssl-crypto"))]
    OpenSsl,
    #[cfg(all(
        not(feature = "ring-crypto"),
        not(feature = "openssl-crypto"),
        any(feature = "aes-gcm", feature = "chacha20")
    ))]
    RustCrypto,
}

#[cfg(feature = "ring-crypto")]
fn preferred_aead_backend(algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    is_aead_algorithm(algorithm).then_some(AeadBackend::Ring)
}

#[cfg(all(not(feature = "ring-crypto"), feature = "openssl-crypto"))]
fn preferred_aead_backend(algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    is_aead_algorithm(algorithm).then_some(AeadBackend::OpenSsl)
}

#[cfg(all(
    not(feature = "ring-crypto"),
    not(feature = "openssl-crypto"),
    any(feature = "aes-gcm", feature = "chacha20")
))]
fn preferred_aead_backend(algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    (is_aead_algorithm(algorithm) && software_algorithm_is_available(algorithm))
        .then_some(AeadBackend::RustCrypto)
}

#[cfg(not(any(
    feature = "ring-crypto",
    feature = "openssl-crypto",
    feature = "aes-gcm",
    feature = "chacha20"
)))]
fn preferred_aead_backend(_algorithm: EncryptionAlgorithm) -> Option<AeadBackend> {
    None
}

#[allow(unreachable_patterns)]
fn create_aes_128(key: [u8; 16], factory: Option<&dyn HostAeadFactory>) -> Arc<dyn Encryptor> {
    let fallback = match preferred_aead_backend(EncryptionAlgorithm::AesGcm) {
        #[cfg(feature = "ring-crypto")]
        Some(AeadBackend::Ring) => Arc::new(ring::RingCipher::new_aes128_gcm(key)),
        #[cfg(all(not(feature = "ring-crypto"), feature = "openssl-crypto"))]
        Some(AeadBackend::OpenSsl) => Arc::new(openssl::OpenSslCipher::new_aes128_gcm(key)),
        #[cfg(all(
            not(feature = "ring-crypto"),
            not(feature = "openssl-crypto"),
            feature = "aes-gcm"
        ))]
        Some(AeadBackend::RustCrypto) => Arc::new(aes_gcm::AesGcmCipher::new_128(key)),
        _ => unavailable_encryptor("aes-gcm"),
    };
    maybe_offload_aead(EncryptionAlgorithm::AesGcm, &key, fallback, factory)
}

#[allow(unreachable_patterns)]
fn create_aes_256(key: [u8; 32], factory: Option<&dyn HostAeadFactory>) -> Arc<dyn Encryptor> {
    let fallback = match preferred_aead_backend(EncryptionAlgorithm::Aes256Gcm) {
        #[cfg(feature = "ring-crypto")]
        Some(AeadBackend::Ring) => Arc::new(ring::RingCipher::new_aes256_gcm(key)),
        #[cfg(all(not(feature = "ring-crypto"), feature = "openssl-crypto"))]
        Some(AeadBackend::OpenSsl) => Arc::new(openssl::OpenSslCipher::new_aes256_gcm(key)),
        #[cfg(all(
            not(feature = "ring-crypto"),
            not(feature = "openssl-crypto"),
            feature = "aes-gcm"
        ))]
        Some(AeadBackend::RustCrypto) => Arc::new(aes_gcm::AesGcmCipher::new_256(key)),
        _ => unavailable_encryptor("aes-256-gcm"),
    };
    maybe_offload_aead(EncryptionAlgorithm::Aes256Gcm, &key, fallback, factory)
}

#[allow(unreachable_patterns)]
fn create_chacha20(key: [u8; 32], factory: Option<&dyn HostAeadFactory>) -> Arc<dyn Encryptor> {
    let fallback = match preferred_aead_backend(EncryptionAlgorithm::ChaCha20) {
        #[cfg(feature = "ring-crypto")]
        Some(AeadBackend::Ring) => Arc::new(ring::RingCipher::new_chacha20(key)),
        #[cfg(all(not(feature = "ring-crypto"), feature = "openssl-crypto"))]
        Some(AeadBackend::OpenSsl) => Arc::new(openssl::OpenSslCipher::new_chacha20(key)),
        #[cfg(all(
            not(feature = "ring-crypto"),
            not(feature = "openssl-crypto"),
            feature = "chacha20"
        ))]
        Some(AeadBackend::RustCrypto) => Arc::new(chacha20::ChaCha20Cipher::new(key)),
        _ => unavailable_encryptor("chacha20"),
    };
    maybe_offload_aead(EncryptionAlgorithm::ChaCha20, &key, fallback, factory)
}

fn maybe_offload_aead(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    fallback: Arc<dyn Encryptor>,
    factory: Option<&dyn HostAeadFactory>,
) -> Arc<dyn Encryptor> {
    let factory =
        factory.or_else(|| default_host_aead_factory().map(|f| f as &dyn HostAeadFactory));
    if let Some(factory) = factory
        && let Some(encryptor) = factory.create_aead(algorithm, key, fallback.clone())
    {
        return encryptor;
    }
    fallback
}

pub(crate) fn validate_algorithm_with_factory(
    algorithm: &str,
    factory: Option<&dyn HostAeadFactory>,
) -> Result<(), Error> {
    let parsed = algorithm
        .parse::<EncryptionAlgorithm>()
        .map_err(|_| Error::InvalidAlgorithm(algorithm.to_owned()))?;
    if algorithm_is_available_with_factory(parsed, factory) {
        Ok(())
    } else {
        Err(Error::AlgorithmUnavailable(parsed.to_string()))
    }
}

pub(crate) fn validate_session_algorithm(name: &str) -> Result<(), Error> {
    let algorithm = name
        .parse()
        .map_err(|_| Error::InvalidAlgorithm(name.to_owned()))?;
    if !is_aead_algorithm(algorithm) {
        return Err(Error::InvalidAlgorithm(name.to_owned()));
    }
    if !algorithm_is_available(algorithm) {
        return Err(Error::AlgorithmUnavailable(algorithm.to_string()));
    }
    Ok(())
}

pub(crate) fn validate_session_algorithms(send: &str, recv: &str) -> Result<(), Error> {
    validate_session_algorithm(send)?;
    validate_session_algorithm(recv)
}

#[cfg(test)]
pub(crate) fn validate_algorithm(algorithm: &str) -> Result<(), Error> {
    validate_algorithm_with_factory(algorithm, None)
}

pub(super) fn effective_algorithm_uses_xor(algorithm: &str) -> bool {
    algorithm.parse() == Ok(EncryptionAlgorithm::Xor)
}

/// 按算法名称与可选宿主 AEAD 工厂创建加密器。宿主工厂未提供实现时回退到内置软件后端。
pub(crate) fn create_encryptor_with_factory(
    algorithm: &str,
    key_128: [u8; 16],
    key_256: [u8; 32],
    factory: Option<&dyn HostAeadFactory>,
) -> Arc<dyn Encryptor> {
    let Ok(algorithm) = algorithm.parse::<EncryptionAlgorithm>() else {
        return invalid_encryptor(algorithm);
    };

    match algorithm {
        EncryptionAlgorithm::Xor => Arc::new(xor::XorCipher::new(&key_128)),
        EncryptionAlgorithm::AesGcm => create_aes_128(key_128, factory),
        EncryptionAlgorithm::Aes256Gcm => create_aes_256(key_256, factory),
        EncryptionAlgorithm::ChaCha20 => create_chacha20(key_256, factory),
    }
}

/// 按算法名称创建加密器。接受用户配置的调用方在构建时校验名称。协议路径遇到无效或未启用的算法时，返回的加密器会在使用时报告具体错误。
pub fn create_encryptor(
    algorithm: &str,
    key_128: [u8; 16],
    key_256: [u8; 32],
) -> Arc<dyn Encryptor> {
    create_encryptor_with_factory(algorithm, key_128, key_256, None)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[cfg(any(
        feature = "aes-gcm",
        feature = "chacha20",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    pub(super) fn assert_encryptor_round_trip(cipher: &dyn Encryptor, plaintext: &[u8]) {
        use crate::packet::StandardAeadTail;
        use zerocopy::FromBytes as _;

        let mut packet = ZCPacket::new_with_payload(plaintext);
        packet.fill_peer_manager_hdr(1, 2, 1);
        cipher.encrypt(&mut packet).unwrap();
        assert_eq!(
            packet.payload().len(),
            plaintext.len() + StandardAeadTail::SIZE
        );
        assert!(packet.peer_manager_header().unwrap().is_encrypted());
        cipher.decrypt(&mut packet).unwrap();
        assert_eq!(packet.payload(), plaintext);
        assert!(!packet.peer_manager_header().unwrap().is_encrypted());

        let nonce = [3u8; StandardAeadTail::NONCE_SIZE];
        let mut p1 = ZCPacket::new_with_payload(plaintext);
        p1.fill_peer_manager_hdr(1, 2, 1);
        cipher.encrypt_with_nonce(&mut p1, Some(&nonce)).unwrap();

        let mut p2 = ZCPacket::new_with_payload(plaintext);
        p2.fill_peer_manager_hdr(1, 2, 1);
        cipher.encrypt_with_nonce(&mut p2, Some(&nonce)).unwrap();

        assert_eq!(p1.payload(), p2.payload());
        let tail = StandardAeadTail::ref_from_suffix(p1.payload()).unwrap().1;
        assert_eq!(tail.nonce, nonce);
        cipher.decrypt(&mut p1).unwrap();
        assert_eq!(p1.payload(), plaintext);
        assert!(!p1.peer_manager_header().unwrap().is_encrypted());
    }

    #[cfg(any(
        all(
            feature = "ring-crypto",
            any(feature = "aes-gcm", feature = "chacha20")
        ),
        all(
            feature = "openssl-crypto",
            any(feature = "aes-gcm", feature = "chacha20", feature = "ring-crypto")
        )
    ))]
    fn assert_interoperable(left: &dyn Encryptor, right: &dyn Encryptor) {
        use crate::packet::{StandardAeadTail, ZCPacket};
        let plaintext = b"cross-backend compatibility";
        let nonce = [9; StandardAeadTail::NONCE_SIZE];
        let mut left_packet = ZCPacket::new_with_payload(plaintext);
        left_packet.fill_peer_manager_hdr(1, 2, 1);
        let mut right_packet = ZCPacket::new_with_payload(plaintext);
        right_packet.fill_peer_manager_hdr(1, 2, 1);

        left.encrypt_with_nonce(&mut left_packet, Some(&nonce))
            .unwrap();
        right
            .encrypt_with_nonce(&mut right_packet, Some(&nonce))
            .unwrap();
        assert_eq!(left_packet.payload(), right_packet.payload());

        left.decrypt(&mut right_packet).unwrap();
        right.decrypt(&mut left_packet).unwrap();
        assert_eq!(left_packet.payload(), plaintext);
        assert_eq!(right_packet.payload(), plaintext);
    }

    #[test]
    fn secure_session_requires_aead_in_both_directions() {
        assert!(matches!(
            validate_session_algorithms("xor", "xor"),
            Err(Error::InvalidAlgorithm(_))
        ));
        if algorithm_is_available(EncryptionAlgorithm::AesGcm) {
            assert!(validate_session_algorithms("aes-gcm", "xor").is_err());
            assert!(validate_session_algorithms("aes-gcm", "aes-256-gcm").is_ok());
        }
    }

    #[test]
    fn network_secret_key_derivation_is_stable() {
        assert_eq!(
            derive_key_128("secret"),
            [
                86, 90, 25, 219, 78, 240, 193, 33, 168, 172, 88, 14, 218, 248, 78, 166,
            ]
        );
        assert_eq!(
            derive_key_256("secret"),
            [
                199, 205, 248, 94, 194, 101, 97, 138, 79, 69, 167, 248, 140, 5, 165, 163, 192, 139,
                166, 217, 166, 152, 28, 230, 146, 109, 150, 196, 66, 242, 231, 140,
            ]
        );
    }

    #[test]
    fn effective_algorithm_only_reports_explicit_xor() {
        assert!(effective_algorithm_uses_xor("xor"));
        assert!(!effective_algorithm_uses_xor(""));
        assert!(!effective_algorithm_uses_xor("unsupported"));
        assert!(!effective_algorithm_uses_xor("aes-gcm"));
    }

    #[cfg(not(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    )))]
    #[test]
    fn unavailable_aes_is_known_but_rejected() {
        assert_eq!(
            validate_algorithm("aes-gcm").unwrap_err().to_string(),
            "encryption algorithm is unavailable in this build: aes-gcm"
        );
    }

    #[cfg(any(
        feature = "aes-gcm",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    #[test]
    fn compiled_aes_is_available() {
        validate_algorithm("aes-gcm").unwrap();
        validate_algorithm("aes-256-gcm").unwrap();
    }

    #[cfg(not(any(
        feature = "chacha20",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    )))]
    #[test]
    fn unavailable_chacha20_is_known_but_rejected() {
        assert_eq!(
            validate_algorithm("chacha20-poly1305")
                .unwrap_err()
                .to_string(),
            "encryption algorithm is unavailable in this build: chacha20"
        );
    }

    #[cfg(any(
        feature = "chacha20",
        feature = "openssl-crypto",
        feature = "ring-crypto"
    ))]
    #[test]
    fn compiled_chacha20_is_available() {
        validate_algorithm("chacha20").unwrap();
    }

    #[test]
    fn host_aead_factory_enables_all_three_aead_algorithms_and_overrides_creation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingCipher(Arc<AtomicUsize>);
        impl Encryptor for CountingCipher {
            fn decrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        struct FakeHostFactory(Arc<AtomicUsize>);
        impl HostAeadFactory for FakeHostFactory {
            fn supports(&self, algorithm: EncryptionAlgorithm) -> bool {
                matches!(
                    algorithm,
                    EncryptionAlgorithm::AesGcm
                        | EncryptionAlgorithm::Aes256Gcm
                        | EncryptionAlgorithm::ChaCha20
                )
            }

            fn create_aead(
                &self,
                _algorithm: EncryptionAlgorithm,
                _key: &[u8],
                _fallback: Arc<dyn Encryptor>,
            ) -> Option<Arc<dyn Encryptor>> {
                Some(Arc::new(CountingCipher(self.0.clone())))
            }
        }

        let hits = Arc::new(AtomicUsize::new(0));
        let factory = FakeHostFactory(hits.clone());
        for name in ["aes-gcm", "aes-256-gcm", "chacha20"] {
            validate_algorithm_with_factory(name, Some(&factory)).unwrap();
            let cipher = create_encryptor_with_factory(name, [1; 16], [2; 32], Some(&factory));
            let mut pkt = ZCPacket::new_with_payload(b"hello");
            pkt.fill_peer_manager_hdr(1, 2, 1);
            cipher.encrypt(&mut pkt).unwrap();
        }
        assert_eq!(hits.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn preferred_backend_matches_compiled_features() {
        for algorithm in [
            EncryptionAlgorithm::AesGcm,
            EncryptionAlgorithm::Aes256Gcm,
            EncryptionAlgorithm::ChaCha20,
        ] {
            #[cfg(feature = "ring-crypto")]
            let expected = Some(AeadBackend::Ring);
            #[cfg(all(not(feature = "ring-crypto"), feature = "openssl-crypto"))]
            let expected = Some(AeadBackend::OpenSsl);
            #[cfg(all(
                not(feature = "ring-crypto"),
                not(feature = "openssl-crypto"),
                any(feature = "aes-gcm", feature = "chacha20")
            ))]
            let expected =
                software_algorithm_is_available(algorithm).then_some(AeadBackend::RustCrypto);
            #[cfg(not(any(
                feature = "ring-crypto",
                feature = "openssl-crypto",
                feature = "aes-gcm",
                feature = "chacha20"
            )))]
            let expected = None;

            assert_eq!(preferred_aead_backend(algorithm), expected);
        }
    }

    #[cfg(all(feature = "ring-crypto", feature = "aes-gcm"))]
    #[test]
    fn ring_and_rustcrypto_aes_are_interoperable() {
        assert_interoperable(
            &ring::RingCipher::new_aes128_gcm([1; 16]),
            &aes_gcm::AesGcmCipher::new_128([1; 16]),
        );
        assert_interoperable(
            &ring::RingCipher::new_aes256_gcm([2; 32]),
            &aes_gcm::AesGcmCipher::new_256([2; 32]),
        );
    }

    #[cfg(all(feature = "ring-crypto", feature = "chacha20"))]
    #[test]
    fn ring_and_rustcrypto_chacha20_are_interoperable() {
        assert_interoperable(
            &ring::RingCipher::new_chacha20([3; 32]),
            &chacha20::ChaCha20Cipher::new([3; 32]),
        );
    }

    #[cfg(all(feature = "openssl-crypto", feature = "aes-gcm"))]
    #[test]
    fn openssl_and_rustcrypto_aes_are_interoperable() {
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes128_gcm([1; 16]),
            &aes_gcm::AesGcmCipher::new_128([1; 16]),
        );
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes256_gcm([2; 32]),
            &aes_gcm::AesGcmCipher::new_256([2; 32]),
        );
    }

    #[cfg(all(feature = "openssl-crypto", feature = "chacha20"))]
    #[test]
    fn openssl_and_rustcrypto_chacha20_are_interoperable() {
        assert_interoperable(
            &openssl::OpenSslCipher::new_chacha20([3; 32]),
            &chacha20::ChaCha20Cipher::new([3; 32]),
        );
    }

    #[cfg(all(feature = "openssl-crypto", feature = "ring-crypto"))]
    #[test]
    fn openssl_and_ring_algorithms_are_interoperable() {
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes128_gcm([1; 16]),
            &ring::RingCipher::new_aes128_gcm([1; 16]),
        );
        assert_interoperable(
            &openssl::OpenSslCipher::new_aes256_gcm([2; 32]),
            &ring::RingCipher::new_aes256_gcm([2; 32]),
        );
        assert_interoperable(
            &openssl::OpenSslCipher::new_chacha20([3; 32]),
            &ring::RingCipher::new_chacha20([3; 32]),
        );
    }

    #[test]
    fn invalid_algorithm_is_rejected() {
        assert_eq!(
            validate_algorithm("rot13").unwrap_err().to_string(),
            "invalid encryption algorithm: rot13"
        );
    }
}
