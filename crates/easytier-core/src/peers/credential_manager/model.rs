use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{config::toml::ManagedCredentialConfig, proto::peer_rpc::TrustedCredentialPubkey};

fn default_true() -> bool {
    true
}

pub(super) fn current_unix_timestamp() -> i64 {
    crate::foundation::time::unix_timestamp() as i64
}

/// 已去除首尾空白且非空的凭证标识。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub(super) struct CredentialId(pub(super) String);

impl CredentialId {
    pub(super) fn normalized(raw: &str) -> Result<&str, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Err("credential_id must not be empty")
        } else {
            Ok(trimmed)
        }
    }

    pub(super) fn parse(raw: &str) -> Result<Self, &'static str> {
        Self::normalized(raw).map(|id| Self(id.to_owned()))
    }
}

impl TryFrom<String> for CredentialId {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        if Self::normalized(&raw)? == raw {
            Ok(Self(raw))
        } else {
            Err("expected a canonical credential_id")
        }
    }
}

impl std::borrow::Borrow<str> for CredentialId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CredentialId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// 签发受管凭证时的授权和有效期选项。
#[derive(Debug, Clone)]
pub struct CredentialCreateOptions {
    /// 凭证允许加入的 ACL 组。
    pub groups: Vec<String>,
    /// 是否允许持有者中继数据。
    pub allow_relay: bool,
    /// 允许持有者通告的代理网段。
    pub allowed_proxy_cidrs: Vec<String>,
    /// 凭证有效时长。
    pub ttl: Duration,
    /// 用于管理和撤销的凭证标识。
    pub credential_id: Option<String>,
    /// 是否允许凭证并发复用。
    pub reusable: bool,
}

/// 新增或更新凭证时的完整参数。
#[derive(Debug, Clone)]
pub struct CredentialUpsertOptions {
    /// 用于管理和撤销的凭证标识。
    pub credential_id: String,
    /// 认证使用的凭证密钥。
    pub credential_secret: String,
    /// 凭证允许加入的 ACL 组。
    pub groups: Vec<String>,
    /// 是否允许持有者中继数据。
    pub allow_relay: bool,
    /// 允许持有者通告的代理网段。
    pub allowed_proxy_cidrs: Vec<String>,
    /// 凭证过期的 Unix 时间戳。
    pub expiry_unix: i64,
    /// 是否允许凭证并发复用。
    pub reusable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct CredentialGrant {
    pub(super) groups: Vec<String>,
    allow_relay: bool,
    pub(super) allowed_proxy_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    pub(super) reusable: bool,
}

#[derive(Debug)]
pub(super) struct InvalidAllowedProxyCidr(pub(super) String);

impl std::fmt::Display for InvalidAllowedProxyCidr {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid allowed_proxy_cidr: {}", self.0)
    }
}

impl CredentialGrant {
    pub(super) fn new(
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        reusable: bool,
    ) -> Result<Self, InvalidAllowedProxyCidr> {
        let mut grant = Self {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            reusable,
        };
        grant.normalize()?;
        Ok(grant)
    }

    pub(super) fn normalize(&mut self) -> Result<(), InvalidAllowedProxyCidr> {
        for cidr in &mut self.allowed_proxy_cidrs {
            let normalized = cidr.trim().to_owned();
            normalized
                .parse::<cidr::IpCidr>()
                .map_err(|_| InvalidAllowedProxyCidr(normalized.clone()))?;
            *cidr = normalized;
        }
        Ok(())
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub(super) fn for_attached_peer(groups: Vec<String>) -> Self {
        Self {
            groups,
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            reusable: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CredentialEntry {
    pub(super) pubkey: String,
    #[serde(default)]
    pub(super) secret: String,
    #[serde(flatten)]
    pub(super) grant: CredentialGrant,
    pub(super) expiry_unix: i64,
    pub(super) created_at_unix: i64,
}

impl CredentialEntry {
    pub(super) fn is_active_at(&self, now: i64) -> bool {
        self.expiry_unix > now
    }

    pub(super) fn to_trusted_credential(&self) -> Option<TrustedCredentialPubkey> {
        Some(TrustedCredentialPubkey {
            pubkey: decode_pubkey_b64(&self.pubkey)?,
            groups: self.grant.groups.clone(),
            allow_relay: self.grant.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.grant.allowed_proxy_cidrs.clone(),
            reusable: Some(self.grant.reusable),
        })
    }

    pub(super) fn to_credential_info(&self, credential_id: &CredentialId) -> CredentialInfo {
        CredentialInfo {
            credential_id: credential_id.to_string(),
            groups: self.grant.groups.clone(),
            allow_relay: self.grant.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.grant.allowed_proxy_cidrs.clone(),
            reusable: Some(self.grant.reusable),
            public_key_fingerprint: public_key_fingerprint(&self.pubkey).unwrap_or_default(),
        }
    }

    pub(super) fn from_managed(
        entry: &ManagedCredentialConfig,
        credential_id: &CredentialId,
    ) -> Result<Self, String> {
        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(entry.credential_secret.trim())
            .map_err(|_| format!("credential_secret for {credential_id} must be base64"))?
            .try_into()
            .map_err(|_| format!("credential_secret for {credential_id} must contain 32 bytes"))?;
        let private = StaticSecret::from(private_bytes);
        let grant = CredentialGrant::new(
            entry.groups.clone(),
            entry.allow_relay,
            entry.allowed_proxy_cidrs.clone(),
            entry.reusable,
        )
        .map_err(|error| {
            format!(
                "invalid allowed_proxy_cidr for {credential_id}: {}",
                error.0
            )
        })?;
        Ok(Self {
            pubkey: BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()),
            secret: BASE64_STANDARD.encode(private.as_bytes()),
            grant,
            expiry_unix: entry.expiry_unix,
            created_at_unix: 0,
        })
    }
}

/// 可供管理接口查询的凭证信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    /// 用于管理和撤销的凭证标识。
    pub credential_id: String,
    /// 凭证允许加入的 ACL 组。
    pub groups: Vec<String>,
    /// 是否允许持有者中继数据。
    pub allow_relay: bool,
    /// 凭证过期的 Unix 时间戳。
    pub expiry_unix: i64,
    /// 允许持有者通告的代理网段。
    pub allowed_proxy_cidrs: Vec<String>,
    /// 是否允许凭证并发复用。
    pub reusable: Option<bool>,
    /// 凭证公钥的指纹。
    pub public_key_fingerprint: String,
}

/// 新签发的凭证及其密钥。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCredential {
    /// 用于管理和撤销的凭证标识。
    pub credential_id: String,
    /// 交付给凭证持有者的密钥。
    pub secret: String,
    /// 凭证过期的 Unix 时间戳。
    pub expiry_unix: i64,
    /// 此次操作是否变更了凭证状态。
    pub changed: bool,
}

/// 持久化受管凭证的宿主接口。
pub trait CredentialStorage: Send + Sync + 'static {
    /// 加载已保存的凭证。
    fn load(&self) -> anyhow::Result<Option<String>>;

    /// 原子替换已提交的凭证快照。失败后必须仍可读取原快照。
    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()>;
}

pub(super) fn decode_pubkey_b64(s: &str) -> Option<Vec<u8>> {
    let decoded = BASE64_STANDARD.decode(s).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    Some(decoded)
}

pub(super) fn public_key_fingerprint(pubkey: &str) -> Option<String> {
    let decoded = decode_pubkey_b64(pubkey)?;
    Some(
        Sha256::digest(decoded)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}
