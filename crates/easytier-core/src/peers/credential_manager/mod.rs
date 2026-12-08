mod model;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

use atomic_shim::{AtomicI64, AtomicU64};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use parking_lot::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{config::toml::ManagedCredentialConfig, proto::peer_rpc::TrustedCredentialPubkeyProof};

pub(crate) use model::CredentialEntry;
pub use model::{
    CredentialCreateOptions, CredentialInfo, CredentialStorage, CredentialUpsertOptions,
    GeneratedCredential,
};
use model::{CredentialGrant, CredentialId, current_unix_timestamp};

#[derive(Default)]
struct CredentialState {
    base: HashMap<CredentialId, CredentialEntry>,
    managed: HashMap<CredentialId, CredentialEntry>,
    pending_managed: Option<HashMap<CredentialId, CredentialEntry>>,
    ephemeral: HashMap<uuid::Uuid, CredentialEntry>,
    // 32 字节原始公钥 -> 过期时间戳（临时凭证为 i64::MAX），加速热路径 O(1) 查验。
    pubkey_index: HashMap<[u8; 32], i64>,
}

impl CredentialState {
    fn decode_pubkey(encoded: &str) -> Option<[u8; 32]> {
        let decoded = BASE64_STANDARD.decode(encoded).ok()?;
        decoded.try_into().ok()
    }

    fn rebuild_pubkey_index(&mut self) -> i64 {
        self.pubkey_index.clear();
        let mut earliest_expiry = i64::MAX;
        for entry in self.base.values().chain(self.managed.values()) {
            earliest_expiry = earliest_expiry.min(entry.expiry_unix);
            if let Some(key) = Self::decode_pubkey(&entry.pubkey) {
                self.pubkey_index
                    .entry(key)
                    .and_modify(|exp| *exp = (*exp).max(entry.expiry_unix))
                    .or_insert(entry.expiry_unix);
            }
        }
        for entry in self.ephemeral.values() {
            if let Some(key) = Self::decode_pubkey(&entry.pubkey) {
                self.pubkey_index.insert(key, i64::MAX);
            }
        }
        earliest_expiry
    }
}

pub(crate) struct CredentialManager {
    state: Mutex<CredentialState>,
    // 独立于内存状态锁的持久化串行锁，避免磁盘 I/O 阻塞只读查验。
    storage_lock: Mutex<()>,
    storage: Option<Arc<dyn CredentialStorage>>,
    storage_load_error: Option<String>,
    generation: AtomicU64,
    earliest_expiry_unix: AtomicI64,
}

/// 已验证且等待安装的受管凭证集合。
#[cfg(feature = "web-client")]
pub(crate) struct ManagedCredentialReplacement<'a> {
    manager: &'a CredentialManager,
    changed: bool,
    installed: bool,
}

#[cfg(feature = "web-client")]
impl Drop for ManagedCredentialReplacement<'_> {
    fn drop(&mut self) {
        if self.changed && !self.installed {
            self.manager.state.lock().pending_managed = None;
        }
    }
}

impl Default for CredentialManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 验证中央网络下发的凭证，其标识须已归一化。
#[cfg(any(feature = "management-rpc", feature = "browser-config"))]
pub fn validate_canonical_managed_credential_set(
    credentials: &[crate::proto::api::manage::ManagedCredentialConfig],
) -> Result<(), String> {
    let credentials: Vec<_> = credentials
        .iter()
        .map(|credential| ManagedCredentialConfig {
            credential_id: credential.credential_id.clone(),
            credential_secret: credential.credential_secret.clone(),
            groups: credential.groups.clone(),
            allow_relay: credential.allow_relay,
            allowed_proxy_cidrs: credential.allowed_proxy_cidrs.clone(),
            expiry_unix: credential.expiry_unix,
            reusable: credential.reusable.unwrap_or(true),
        })
        .collect();
    CredentialManager::build_managed_entries(&credentials, |id| {
        CredentialId::try_from(id.to_owned())
    })
    .map(|_| ())
}

impl CredentialManager {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CredentialState::default()),
            storage_lock: Mutex::new(()),
            storage: None,
            storage_load_error: None,
            generation: AtomicU64::new(1),
            earliest_expiry_unix: AtomicI64::new(i64::MAX),
        }
    }

    pub fn from_storage(storage: Arc<dyn CredentialStorage>) -> Self {
        let loaded = match storage.load() {
            Ok(Some(serialized)) => serde_json::from_str(&serialized)
                .map_err(anyhow::Error::from)
                .and_then(Self::normalize_loaded_entries),
            Ok(None) => Ok(HashMap::new()),
            Err(error) => Err(error),
        };
        let (base, storage_load_error) = match loaded {
            Ok(base) => (base, None),
            Err(error) => {
                tracing::error!(?error, "credential storage is unavailable");
                (HashMap::new(), Some(error.to_string()))
            }
        };
        let mut state = CredentialState {
            base,
            ..Default::default()
        };
        let earliest_expiry = state.rebuild_pubkey_index();
        Self {
            state: Mutex::new(state),
            storage_lock: Mutex::new(()),
            storage: Some(storage),
            storage_load_error,
            generation: AtomicU64::new(1),
            earliest_expiry_unix: AtomicI64::new(earliest_expiry),
        }
    }

    /// 返回凭证变更代次与最近过期时间，用于事件驱动地跳过无变化的路由通告重建。
    pub fn fingerprint(&self) -> (u64, i64) {
        (
            self.generation.load(Ordering::Acquire),
            self.earliest_expiry_unix.load(Ordering::Acquire),
        )
    }

    fn finish_mutation(&self, state: &mut CredentialState) {
        let earliest = state.rebuild_pubkey_index();
        self.earliest_expiry_unix.store(earliest, Ordering::Release);
        self.generation.fetch_add(1, Ordering::Release);
    }

    fn mutate_base_store<R>(
        &self,
        prepare: impl FnOnce(
            &CredentialState,
        )
            -> Result<Option<(HashMap<CredentialId, CredentialEntry>, R)>, String>,
        unchanged: R,
    ) -> Result<R, String> {
        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        // 所有可能占用新标识或公钥的写入均按 storage_lock → state 加锁，
        // 避免持久化期间另一个来源预留同一身份。验证握手的读路径只使用 state。
        let _storage_guard = self.storage_lock.lock();
        let Some((updated, result)) = ({
            let state = self.state.lock();
            prepare(&state)?
        }) else {
            return Ok(unchanged);
        };
        self.store_base(&updated)
            .map_err(|error| format!("failed to store credentials: {error}"))?;
        let mut state = self.state.lock();
        state.base = updated;
        self.finish_mutation(&mut state);
        Ok(result)
    }

    fn pubkey_in_use_in(
        base: &HashMap<CredentialId, CredentialEntry>,
        state: &CredentialState,
        pubkey: &str,
    ) -> bool {
        base.values()
            .chain(Self::managed_values(state))
            .chain(state.ephemeral.values())
            .any(|existing| existing.pubkey == pubkey)
    }

    fn normalize_loaded_entries(
        mut entries: HashMap<CredentialId, CredentialEntry>,
    ) -> anyhow::Result<HashMap<CredentialId, CredentialEntry>> {
        for (credential_id, entry) in &mut entries {
            entry.grant.normalize().map_err(|error| {
                anyhow::anyhow!("invalid stored credential {credential_id}: {error}")
            })?;
        }
        Ok(entries)
    }

    pub fn generate_credential_with_options(
        &self,
        options: CredentialCreateOptions,
    ) -> Result<GeneratedCredential, String> {
        let CredentialCreateOptions {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            reusable,
        } = options;
        let mut unchanged = None;
        let result = self.mutate_base_store(
            |state| {
                let now = current_unix_timestamp();
                let mut updated = state.base.clone();
                updated.retain(|_, entry| entry.is_active_at(now));
                let id = if let Some(id) = credential_id
                    .as_deref()
                    .and_then(|id| CredentialId::parse(id).ok())
                {
                    if Self::managed_contains_id(state, &id) {
                        return Err(format!("credential_id {id} is managed by configuration"));
                    }
                    if let Some(existing) = updated.get(&id)
                        && !existing.secret.is_empty()
                    {
                        unchanged = Some(GeneratedCredential {
                            credential_id: id.0,
                            secret: existing.secret.clone(),
                            expiry_unix: existing.expiry_unix,
                            changed: false,
                        });
                        return Ok(None);
                    }
                    id
                } else {
                    loop {
                        let id = CredentialId(uuid::Uuid::new_v4().to_string());
                        if !updated.contains_key(&id) && !Self::managed_contains_id(state, &id) {
                            break id;
                        }
                    }
                };
                let grant =
                    CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
                        .map_err(|error| error.to_string())?;

                let expiry_unix = i64::try_from(ttl.as_secs())
                    .ok()
                    .and_then(|seconds| now.checked_add(seconds))
                    .ok_or("credential expiry exceeds the Unix timestamp range")?;
                let (entry, secret) = loop {
                    let generated = Self::build_entry(grant.clone(), now, expiry_unix);
                    if !Self::pubkey_in_use_in(&updated, state, &generated.0.pubkey) {
                        break generated;
                    }
                };
                updated.insert(id.clone(), entry);
                Ok(Some((
                    updated,
                    Some(GeneratedCredential {
                        credential_id: id.0,
                        secret,
                        expiry_unix,
                        changed: true,
                    }),
                )))
            },
            None,
        )?;
        Ok(result.or(unchanged).expect("either changed or unchanged"))
    }

    fn build_entry(
        grant: CredentialGrant,
        now: i64,
        expiry_unix: i64,
    ) -> (CredentialEntry, String) {
        let private = StaticSecret::random();
        let public = PublicKey::from(&private);
        let pubkey = BASE64_STANDARD.encode(public.as_bytes());
        let secret = BASE64_STANDARD.encode(private.as_bytes());

        let entry = CredentialEntry {
            pubkey,
            secret: secret.clone(),
            grant,
            expiry_unix,
            created_at_unix: now,
        };
        (entry, secret)
    }

    pub fn revoke_credential(&self, credential_id: &str) -> Result<bool, String> {
        self.mutate_base_store(
            |state| {
                if !state.base.contains_key(credential_id) {
                    return Ok(None);
                }
                let mut updated = state.base.clone();
                updated.remove(credential_id);
                Ok(Some((updated, true)))
            },
            false,
        )
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub fn register_ephemeral_credential(
        &self,
        public_key: [u8; 32],
        groups: Vec<String>,
    ) -> Result<uuid::Uuid, String> {
        let entry = CredentialEntry {
            pubkey: BASE64_STANDARD.encode(public_key),
            secret: String::new(),
            grant: CredentialGrant::for_attached_peer(groups),
            expiry_unix: i64::MAX,
            created_at_unix: current_unix_timestamp(),
        };

        let _storage_guard = self.storage_lock.lock();
        let mut state = self.state.lock();
        if Self::pubkey_in_use_in(&state.base, &state, &entry.pubkey) {
            return Err("credential public key is already registered".to_owned());
        }

        let credential_id = uuid::Uuid::new_v4();
        state.ephemeral.insert(credential_id, entry);
        self.finish_mutation(&mut state);
        Ok(credential_id)
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub fn update_ephemeral_credential_groups(
        &self,
        credential_id: uuid::Uuid,
        groups: Vec<String>,
    ) -> Option<bool> {
        let mut state = self.state.lock();
        let credential = state.ephemeral.get_mut(&credential_id)?;
        if credential.grant.groups == groups {
            return Some(false);
        }
        credential.grant.groups = groups;
        self.generation.fetch_add(1, Ordering::Release);
        Some(true)
    }

    #[cfg(any(feature = "vpn-portal", test))]
    pub fn revoke_ephemeral_credential(&self, credential_id: uuid::Uuid) -> bool {
        let mut state = self.state.lock();
        let removed = state.ephemeral.remove(&credential_id).is_some();
        if removed {
            self.finish_mutation(&mut state);
        }
        removed
    }

    pub fn upsert_credential(&self, options: CredentialUpsertOptions) -> Result<bool, String> {
        let CredentialUpsertOptions {
            credential_id,
            credential_secret,
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            expiry_unix,
            reusable,
        } = options;
        let credential_id = CredentialId::parse(&credential_id)?;
        if expiry_unix <= current_unix_timestamp() {
            return Err("expiry_unix must be in the future".to_string());
        }

        let private_bytes: [u8; 32] = BASE64_STANDARD
            .decode(credential_secret.trim())
            .map_err(|_| "credential_secret must be base64".to_string())?
            .try_into()
            .map_err(|_| "credential_secret must contain 32 bytes".to_string())?;
        let private = StaticSecret::from(private_bytes);
        let grant = CredentialGrant::new(groups, allow_relay, allowed_proxy_cidrs, reusable)
            .map_err(|error| error.to_string())?;
        let entry = CredentialEntry {
            pubkey: BASE64_STANDARD.encode(PublicKey::from(&private).as_bytes()),
            secret: BASE64_STANDARD.encode(private.as_bytes()),
            grant,
            expiry_unix,
            created_at_unix: current_unix_timestamp(),
        };

        self.mutate_base_store(
            |state| {
                if Self::managed_contains_id(state, &credential_id) {
                    return Err(format!(
                        "credential_id {credential_id} is managed by configuration"
                    ));
                }
                if state.base.iter().chain(Self::managed_entries(state)).any(
                    |(existing_id, existing)| {
                        existing_id != &credential_id && existing.pubkey == entry.pubkey
                    },
                ) {
                    return Err(
                        "credential_secret is already used by another credential_id".to_string()
                    );
                }
                if state
                    .ephemeral
                    .values()
                    .any(|existing| existing.pubkey == entry.pubkey)
                {
                    return Err("credential public key is already registered".to_owned());
                }
                let changed = state.base.get(&credential_id).is_none_or(|existing| {
                    existing.secret != entry.secret
                        || existing.pubkey != entry.pubkey
                        || existing.grant != entry.grant
                        || existing.expiry_unix != entry.expiry_unix
                });
                if !changed {
                    return Ok(None);
                }

                let mut updated = state.base.clone();
                updated.insert(credential_id, entry);
                Ok(Some((updated, true)))
            },
            false,
        )
    }

    pub fn remove_expired_credentials(&self) -> bool {
        self.remove_expired_credentials_at(current_unix_timestamp())
    }

    fn remove_expired_credentials_at(&self, now: i64) -> bool {
        // 快路径：无过期凭证时零分配返回，不克隆哈希表也不获取持久化锁。
        if self.earliest_expiry_unix.load(Ordering::Acquire) > now {
            return false;
        }
        let _storage_guard = self.storage_lock.lock();
        let updated = {
            let state = self.state.lock();
            if state.base.values().all(|entry| entry.is_active_at(now)) {
                return false;
            }
            let mut updated = state.base.clone();
            updated.retain(|_, entry| entry.is_active_at(now));
            updated
        };
        if let Err(error) = self.store_base(&updated) {
            tracing::warn!(?error, "failed to remove expired credentials");
            return false;
        }
        let mut state = self.state.lock();
        state.base = updated;
        self.finish_mutation(&mut state);
        true
    }

    pub fn get_trusted_pubkeys(&self, network_secret: &str) -> Vec<TrustedCredentialPubkeyProof> {
        let now = current_unix_timestamp();
        let to_proof = |entry: &CredentialEntry| {
            entry.to_trusted_credential().map(|credential| {
                TrustedCredentialPubkeyProof::new_signed(credential, network_secret)
            })
        };
        let state = self.state.lock();
        let mut trusted = state
            .base
            .values()
            .chain(state.managed.values())
            .filter(|entry| entry.is_active_at(now))
            .filter_map(to_proof)
            .collect::<Vec<_>>();
        trusted.extend(state.ephemeral.values().filter_map(to_proof));
        trusted
    }

    pub fn is_pubkey_trusted(&self, pubkey: &[u8]) -> bool {
        let Ok(key): Result<[u8; 32], _> = pubkey.try_into() else {
            return false;
        };
        let now = current_unix_timestamp();
        let state = self.state.lock();
        state
            .pubkey_index
            .get(&key)
            .is_some_and(|&expiry| expiry == i64::MAX || expiry > now)
    }

    pub fn list_credentials(&self) -> Vec<CredentialInfo> {
        let now = current_unix_timestamp();

        let state = self.state.lock();
        let mut credentials = state
            .base
            .iter()
            .chain(state.managed.iter())
            .filter(|(_, entry)| entry.is_active_at(now))
            .map(|(id, entry)| entry.to_credential_info(id))
            .collect::<Vec<_>>();
        credentials.sort_unstable_by(|left, right| left.credential_id.cmp(&right.credential_id));
        credentials
    }

    pub fn install_initial_managed_credentials(
        &self,
        credentials: &[ManagedCredentialConfig],
    ) -> Result<(), String> {
        self.ensure_storage_available()
            .map_err(|error| error.to_string())?;
        let replacement = Self::build_managed_entries(credentials, CredentialId::parse)?;
        let _storage_guard = self.storage_lock.lock();
        let mut state = self.state.lock();
        Self::validate_managed_conflicts(&state, &replacement)?;
        state.managed = replacement;
        self.finish_mutation(&mut state);
        Ok(())
    }

    /// 持久化候选凭证前检查密钥格式、重复标识或公钥，以及与基础或临时凭证的冲突。
    #[cfg(feature = "web-client")]
    pub fn validate_managed_credentials(
        &self,
        credentials: &[ManagedCredentialConfig],
    ) -> Result<ManagedCredentialReplacement<'_>, String> {
        let replacement = Self::build_managed_entries(credentials, CredentialId::parse)?;
        let _storage_guard = self.storage_lock.lock();
        let mut state = self.state.lock();
        if state.pending_managed.is_some() {
            return Err("managed credential replacement is already pending".to_owned());
        }
        Self::validate_managed_conflicts(&state, &replacement)?;
        let changed = state.managed != replacement;
        if changed {
            state.pending_managed = Some(replacement);
        }
        Ok(ManagedCredentialReplacement {
            manager: self,
            changed,
            installed: false,
        })
    }

    /// 安装经 [`Self::validate_managed_credentials`] 验证且已预留标识和公钥的凭证集合。
    #[cfg(feature = "web-client")]
    pub fn install_managed_credentials(mut replacement: ManagedCredentialReplacement<'_>) -> bool {
        if !replacement.changed {
            return false;
        }
        let mut state = replacement.manager.state.lock();
        state.managed = state
            .pending_managed
            .take()
            .expect("validated managed credential replacement must remain reserved");
        replacement.manager.finish_mutation(&mut state);
        replacement.installed = true;
        true
    }

    fn managed_contains_id(state: &CredentialState, credential_id: &CredentialId) -> bool {
        state.managed.contains_key(credential_id)
            || state
                .pending_managed
                .as_ref()
                .is_some_and(|pending| pending.contains_key(credential_id))
    }

    fn managed_entries(
        state: &CredentialState,
    ) -> impl Iterator<Item = (&CredentialId, &CredentialEntry)> {
        state.managed.iter().chain(
            state
                .pending_managed
                .iter()
                .flat_map(|pending| pending.iter()),
        )
    }

    fn managed_values(state: &CredentialState) -> impl Iterator<Item = &CredentialEntry> {
        Self::managed_entries(state).map(|(_, entry)| entry)
    }

    fn build_managed_entries(
        credentials: &[ManagedCredentialConfig],
        parse_id: impl Fn(&str) -> Result<CredentialId, &'static str>,
    ) -> Result<HashMap<CredentialId, CredentialEntry>, String> {
        let mut entries = HashMap::with_capacity(credentials.len());
        let mut public_keys = HashSet::with_capacity(credentials.len());
        for credential in credentials {
            let credential_id = parse_id(&credential.credential_id)?;
            let entry = CredentialEntry::from_managed(credential, &credential_id)?;
            if !public_keys.insert(entry.pubkey.clone()) {
                return Err("credential_secret is assigned to multiple credential IDs".to_owned());
            }
            if entries.insert(credential_id.clone(), entry).is_some() {
                return Err(format!("duplicate managed credential_id: {credential_id}"));
            }
        }
        Ok(entries)
    }

    fn validate_managed_conflicts(
        state: &CredentialState,
        replacement: &HashMap<CredentialId, CredentialEntry>,
    ) -> Result<(), String> {
        if let Some(credential_id) = replacement.keys().find(|id| state.base.contains_key(*id)) {
            return Err(format!(
                "credential_id {credential_id} is already owned by the credential file"
            ));
        }
        if replacement.values().any(|entry| {
            state
                .base
                .values()
                .chain(state.ephemeral.values())
                .any(|existing| existing.pubkey == entry.pubkey)
        }) {
            return Err("credential public key is already registered".to_owned());
        }
        Ok(())
    }

    fn ensure_storage_available(&self) -> anyhow::Result<()> {
        if let Some(error) = &self.storage_load_error {
            anyhow::bail!("credential storage is unavailable: {error}");
        }
        Ok(())
    }

    fn store_base(&self, base: &HashMap<CredentialId, CredentialEntry>) -> anyhow::Result<()> {
        self.ensure_storage_available()?;
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        storage.store(&serde_json::to_string_pretty(base)?)
    }
}
