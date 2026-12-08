//! 网络身份及握手兼容的共享密钥摘要。

use serde::{Deserialize, Serialize};
use std::{
    collections::hash_map::DefaultHasher,
    fmt,
    hash::{Hash, Hasher},
};

/// 由网络名称和共享密钥计算的摘要。
pub type NetworkSecretDigest = [u8; 32];

/// 握手和网络匹配使用的网络身份。
#[derive(Clone, Serialize, Deserialize)]
pub struct NetworkIdentity {
    /// 节点所属网络的名称。
    pub network_name: String,
    /// 用于认证同一网络节点的共享密钥。
    pub network_secret: Option<String>,
    /// 已计算的共享密钥摘要。
    #[serde(skip)]
    pub network_secret_digest: Option<NetworkSecretDigest>,
}

impl fmt::Debug for NetworkIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkIdentity")
            .field("network_name", &self.network_name)
            .finish_non_exhaustive()
    }
}

impl NetworkIdentity {
    /// 使用网络名称和共享密钥创建身份，并缓存认证所需的摘要。
    pub fn new(network_name: String, network_secret: String) -> Self {
        Self {
            network_secret_digest: Some(network_secret_digest(&network_name, &network_secret)),
            network_name,
            network_secret: Some(network_secret),
        }
    }

    /// 创建使用凭证认证的网络身份。
    pub fn new_credential(network_name: String) -> Self {
        Self {
            network_name,
            network_secret: None,
            network_secret_digest: None,
        }
    }

    /// 返回缓存的摘要，必要时由共享密钥计算。
    pub fn secret_digest(&self) -> Option<NetworkSecretDigest> {
        self.network_secret_digest.or_else(|| {
            self.network_secret
                .as_deref()
                .map(|secret| network_secret_digest(&self.network_name, secret))
        })
    }

    /// 补全当前身份的密钥摘要。
    pub fn with_secret_digest(mut self) -> Self {
        self.network_secret_digest = self.secret_digest();
        self
    }
}

/// 握手使用全零摘要表示未提供密钥。调用方决定检查报文中的摘要还是本地计算的摘要。
pub(crate) fn digest_is_empty(digest: Option<&NetworkSecretDigest>) -> bool {
    digest.is_none_or(|bytes| *bytes == [0; 32])
}

fn network_secret_digest(network_name: &str, network_secret: &str) -> NetworkSecretDigest {
    let mut hasher = DefaultHasher::new();
    hasher.write(network_name.as_bytes());
    hasher.write(network_secret.as_bytes());

    let mut digest = [0; 32];
    for end in [8, 16, 24, 32] {
        digest[end - 8..end].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&digest[..end]);
    }
    digest
}

impl PartialEq for NetworkIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.network_name == other.network_name && self.secret_digest() == other.secret_digest()
    }
}

impl Eq for NetworkIdentity {}

impl Hash for NetworkIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.network_name.hash(state);
        self.secret_digest().hash(state);
    }
}

impl Default for NetworkIdentity {
    fn default() -> Self {
        Self::new("default".to_string(), "".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::BuildHasher;

    #[test]
    fn network_identity_debug_only_exposes_network_name() {
        let identity = NetworkIdentity::new("mesh".to_owned(), "test-fixture".to_owned());
        assert_eq!(
            format!("{identity:?}"),
            r#"NetworkIdentity { network_name: "mesh", .. }"#
        );
    }

    #[test]
    fn network_identity_compares_effective_digests() {
        let local = NetworkIdentity {
            network_name: "net".to_owned(),
            network_secret: Some("secret".to_owned()),
            network_secret_digest: None,
        };
        // 固定旧版握手的摘要字节，以便发现影响跨版本互通的变化。
        let digest = [
            0xaa, 0x5d, 0x4c, 0x9d, 0x51, 0xda, 0xd7, 0x6c, 0x94, 0x05, 0x18, 0xe9, 0xcb, 0xa1,
            0x3d, 0xd7, 0xae, 0x5e, 0x01, 0xda, 0xfb, 0xc4, 0xbd, 0xbb, 0x67, 0x8a, 0xbe, 0xb2,
            0x4c, 0x34, 0xc1, 0x64,
        ];
        assert_eq!(
            NetworkIdentity::new("net".to_owned(), "secret".to_owned()).network_secret_digest,
            Some(digest)
        );
        assert_eq!(local.secret_digest(), Some(digest));
        let mut remote = NetworkIdentity {
            network_name: local.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some(digest),
        };
        assert_eq!(local, remote);
        let hasher = std::hash::BuildHasherDefault::<DefaultHasher>::default();
        assert_eq!(hasher.hash_one(&local), hasher.hash_one(&remote));
        remote.network_secret_digest = Some(network_secret_digest("net", "other"));
        assert_ne!(local, remote);
    }

    #[test]
    fn network_identity_default_matches_native_default_network() {
        assert_eq!(
            NetworkIdentity::default(),
            NetworkIdentity::new("default".to_string(), "".to_string())
        );
    }
}
