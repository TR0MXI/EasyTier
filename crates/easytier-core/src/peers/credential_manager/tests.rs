use super::*;
use std::time::Duration;

fn managed_credential(
    credential_id: &str,
    secret_byte: u8,
    expiry_unix: i64,
) -> ManagedCredentialConfig {
    ManagedCredentialConfig {
        credential_id: credential_id.to_owned(),
        credential_secret: BASE64_STANDARD.encode([secret_byte; 32]),
        groups: vec!["ops".to_owned()],
        allow_relay: false,
        allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
        expiry_unix,
        reusable: true,
    }
}

#[test]
fn credential_id_normalizes_input_and_requires_canonical_storage_keys() {
    let mgr = CredentialManager::new();
    let generated = mgr.generate_credential_with_id(
        Vec::new(),
        false,
        Vec::new(),
        Duration::from_secs(60),
        Some("  ".into()),
    );
    assert!(uuid::Uuid::parse_str(&generated.credential_id).is_ok());
    let mut options = CredentialUpsertOptions {
        credential_id: "  ".into(),
        credential_secret: generated.secret,
        groups: Vec::new(),
        allow_relay: false,
        allowed_proxy_cidrs: Vec::new(),
        expiry_unix: i64::MAX,
        reusable: true,
    };
    let target = CredentialManager::new();
    assert_eq!(
        target.upsert_credential(options.clone()).unwrap_err(),
        "credential_id must not be empty"
    );
    options.credential_id = "  imported  ".into();
    assert!(target.upsert_credential(options).unwrap());
    assert_eq!(target.list_credentials()[0].credential_id, "imported");

    let entries = CredentialManager::build_managed_entries(
        &[managed_credential(" managed ", 3, i64::MAX)],
        CredentialId::parse,
    )
    .unwrap();
    assert!(entries.contains_key("managed"));
    assert!(
        CredentialManager::build_managed_entries(
            &[managed_credential(" ", 3, i64::MAX)],
            CredentialId::parse
        )
        .is_err()
    );
    let mut stored = serde_json::to_value(entries).unwrap();
    let value = stored.as_object_mut().unwrap().remove("managed").unwrap();
    stored[" managed "] = value;
    assert!(serde_json::from_value::<HashMap<CredentialId, CredentialEntry>>(stored).is_err());
}

#[test]
fn managed_credential_trims_allowed_proxy_cidrs() {
    let mut credential = managed_credential("managed", 1, i64::MAX);
    credential.allowed_proxy_cidrs = vec![" 10.0.0.0/24 ".to_owned()];

    let entries =
        CredentialManager::build_managed_entries(&[credential], CredentialId::parse).unwrap();
    let entry = &entries["managed"];

    assert_eq!(entry.grant.allowed_proxy_cidrs, ["10.0.0.0/24"]);
}

#[test]
fn generated_and_imported_credentials_normalize_allowed_proxy_cidrs() {
    let source = CredentialManager::new();
    let generated = source
        .generate_credential_with_options(CredentialCreateOptions {
            groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: vec![" 10.0.0.0/24 ".to_owned()],
            ttl: Duration::from_secs(3600),
            credential_id: None,
            reusable: true,
        })
        .unwrap();
    assert_eq!(
        source.list_credentials()[0].allowed_proxy_cidrs,
        ["10.0.0.0/24"]
    );

    let target = CredentialManager::new();
    target
        .upsert_credential(CredentialUpsertOptions {
            credential_id: "imported".to_owned(),
            credential_secret: generated.secret,
            groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: vec![" 192.168.0.0/16 ".to_owned()],
            expiry_unix: generated.expiry_unix,
            reusable: true,
        })
        .unwrap();
    assert_eq!(
        target.list_credentials()[0].allowed_proxy_cidrs,
        ["192.168.0.0/16"]
    );
}

impl CredentialManager {
    pub(crate) fn generate_credential(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
    ) -> GeneratedCredential {
        self.generate_credential_with_options(CredentialCreateOptions {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id: None,
            reusable: true,
        })
        .unwrap()
    }

    fn generate_credential_with_id(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
        credential_id: Option<String>,
    ) -> GeneratedCredential {
        self.generate_credential_with_options(CredentialCreateOptions {
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            ttl,
            credential_id,
            reusable: true,
        })
        .unwrap()
    }
}

#[derive(Default)]
struct MemoryCredentialStorage {
    serialized: Mutex<Option<String>>,
}

impl CredentialStorage for MemoryCredentialStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        Ok(self.serialized.lock().clone())
    }

    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
        *self.serialized.lock() = Some(serialized_credentials.to_owned());
        Ok(())
    }
}

fn credential_storage_with_proxy_cidr(
    allowed_proxy_cidr: &str,
) -> (Arc<MemoryCredentialStorage>, String) {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let generated = manager.generate_credential(
        Vec::new(),
        false,
        vec!["10.0.0.0/24".to_owned()],
        Duration::from_secs(3600),
    );
    let serialized = storage.serialized.lock().clone().unwrap();
    let mut snapshot: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    snapshot[&generated.credential_id]["allowed_proxy_cidrs"][0] = allowed_proxy_cidr.into();
    *storage.serialized.lock() = Some(serde_json::to_string(&snapshot).unwrap());
    (storage, generated.credential_id)
}

struct FailOnceCredentialStorage {
    serialized: Mutex<Option<String>>,
    fail_next_store: Mutex<bool>,
}

impl Default for FailOnceCredentialStorage {
    fn default() -> Self {
        Self {
            serialized: Mutex::new(None),
            fail_next_store: Mutex::new(true),
        }
    }
}

impl CredentialStorage for FailOnceCredentialStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        Ok(self.serialized.lock().clone())
    }

    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
        let mut fail_next_store = self.fail_next_store.lock();
        if *fail_next_store {
            *fail_next_store = false;
            anyhow::bail!("injected credential storage failure");
        }
        *self.serialized.lock() = Some(serialized_credentials.to_owned());
        Ok(())
    }
}

#[test]
fn generate_and_revoke_credential() {
    let mgr = CredentialManager::new();
    let generated = mgr.generate_credential(
        vec!["guest".to_string()],
        false,
        vec![],
        Duration::from_secs(3600),
    );

    assert!(!generated.credential_id.is_empty());
    assert!(!generated.secret.is_empty());
    assert!(generated.expiry_unix > current_unix_timestamp());
    assert!(generated.changed);
    assert!(uuid::Uuid::parse_str(&generated.credential_id).is_ok());

    let privkey_bytes: [u8; 32] = BASE64_STANDARD
        .decode(&generated.secret)
        .unwrap()
        .try_into()
        .unwrap();
    let private = StaticSecret::from(privkey_bytes);
    let pubkey_bytes = PublicKey::from(&private).as_bytes().to_vec();
    assert!(mgr.is_pubkey_trusted(&pubkey_bytes));

    let trusted = mgr.get_trusted_pubkeys("sec");
    assert_eq!(trusted.len(), 1);
    assert_eq!(
        trusted[0].credential.as_ref().unwrap().groups,
        vec!["guest".to_string()]
    );
    assert_eq!(trusted[0].credential.as_ref().unwrap().reusable, Some(true));

    assert!(mgr.revoke_credential(&generated.credential_id).unwrap());
    assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
    assert!(mgr.get_trusted_pubkeys("sec").is_empty());
}

#[test]
fn fixed_id_reuses_existing_secret() {
    let mgr = CredentialManager::new();
    let fixed_id = "fixed-credential-id".to_string();
    let first = mgr.generate_credential_with_id(
        vec!["group-a".to_string()],
        false,
        vec!["10.0.0.0/24".to_string()],
        Duration::from_secs(3600),
        Some(fixed_id.clone()),
    );
    let second = mgr.generate_credential_with_id(
        vec!["group-b".to_string()],
        true,
        vec!["192.168.0.0/16".to_string()],
        Duration::from_secs(7200),
        Some(fixed_id.clone()),
    );

    assert_eq!(first.credential_id, fixed_id);
    assert_eq!(second.credential_id, fixed_id);
    assert_eq!(first.secret, second.secret);
    assert!(first.changed);
    assert!(!second.changed);

    let list = mgr.list_credentials();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].credential_id, fixed_id);
    assert_eq!(list[0].groups, vec!["group-a".to_string()]);
    assert!(!list[0].allow_relay);
    assert_eq!(list[0].allowed_proxy_cidrs, vec!["10.0.0.0/24".to_string()]);
    assert_eq!(list[0].reusable, Some(true));
    assert_eq!(list[0].public_key_fingerprint.len(), 64);
}

#[test]
fn upsert_credential_preserves_key_attributes_and_storage() {
    let source = CredentialManager::new();
    let generated = source
        .generate_credential_with_options(CredentialCreateOptions {
            groups: vec!["users".to_string()],
            allow_relay: false,
            allowed_proxy_cidrs: vec!["10.0.0.0/8".to_string()],
            ttl: Duration::from_secs(3600),
            credential_id: Some("shared-id".to_string()),
            reusable: false,
        })
        .unwrap();
    let source_info = source.list_credentials().remove(0);
    let options = CredentialUpsertOptions {
        credential_id: generated.credential_id,
        credential_secret: generated.secret,
        groups: source_info.groups.clone(),
        allow_relay: source_info.allow_relay,
        allowed_proxy_cidrs: source_info.allowed_proxy_cidrs.clone(),
        expiry_unix: source_info.expiry_unix,
        reusable: source_info.reusable.unwrap(),
    };

    let storage = Arc::new(MemoryCredentialStorage::default());
    let target = CredentialManager::from_storage(storage.clone());
    assert!(target.upsert_credential(options.clone()).unwrap());
    assert!(!target.upsert_credential(options).unwrap());
    assert_eq!(target.list_credentials(), vec![source_info.clone()]);
    assert_eq!(
        CredentialManager::from_storage(storage).list_credentials(),
        vec![source_info]
    );
}

#[test]
fn upsert_credential_can_retry_after_storage_failure() {
    let source = CredentialManager::new();
    let generated = source.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
    let options = CredentialUpsertOptions {
        credential_id: generated.credential_id,
        credential_secret: generated.secret,
        groups: vec!["users".to_string()],
        allow_relay: false,
        allowed_proxy_cidrs: vec![],
        expiry_unix: generated.expiry_unix,
        reusable: true,
    };

    let storage = Arc::new(FailOnceCredentialStorage::default());
    let target = CredentialManager::from_storage(storage.clone());
    assert!(target.upsert_credential(options.clone()).is_err());
    assert!(target.list_credentials().is_empty());

    assert!(target.upsert_credential(options).unwrap());
    assert_eq!(target.list_credentials().len(), 1);
    assert_eq!(
        CredentialManager::from_storage(storage)
            .list_credentials()
            .len(),
        1
    );
}

#[test]
fn upsert_credential_rejects_public_key_assigned_to_another_id() {
    let source = CredentialManager::new();
    let generated = source.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
    let options = CredentialUpsertOptions {
        credential_id: "original-id".to_string(),
        credential_secret: generated.secret,
        groups: vec!["users".to_string()],
        allow_relay: false,
        allowed_proxy_cidrs: vec![],
        expiry_unix: generated.expiry_unix,
        reusable: true,
    };

    let target = CredentialManager::new();
    assert!(target.upsert_credential(options.clone()).unwrap());

    let duplicate = CredentialUpsertOptions {
        credential_id: "duplicate-id".to_string(),
        groups: vec!["admins".to_string()],
        ..options
    };
    assert_eq!(
        target.upsert_credential(duplicate).unwrap_err(),
        "credential_secret is already used by another credential_id"
    );

    let credentials = target.list_credentials();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].credential_id, "original-id");
    assert_eq!(credentials[0].groups, vec!["users".to_string()]);
}

#[test]
fn unrepresentable_expiry_does_not_create_a_credential() {
    let manager = CredentialManager::new();
    for seconds in [i64::MAX as u64, u64::MAX] {
        let result = manager.generate_credential_with_options(CredentialCreateOptions {
            ttl: Duration::from_secs(seconds),
            credential_id: None,
            reusable: true,
            groups: vec![],
            allow_relay: false,
            allowed_proxy_cidrs: vec![],
        });
        assert!(result.is_err());
    }
    assert!(manager.list_credentials().is_empty());
}

#[test]
fn expired_credentials_are_filtered() {
    let mgr = CredentialManager::new();
    mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600));
    mgr.generate_credential(vec![], false, vec![], Duration::from_secs(0));

    assert_eq!(mgr.list_credentials().len(), 1);
    assert!(mgr.remove_expired_credentials());
    assert_eq!(mgr.list_credentials().len(), 1);
}

#[test]
fn injected_storage_loads_and_persists_mutations() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let generated = manager.generate_credential(vec![], false, vec![], Duration::from_secs(3600));

    let reloaded = CredentialManager::from_storage(storage.clone());
    assert_eq!(
        reloaded.list_credentials()[0].credential_id,
        generated.credential_id
    );

    assert!(manager.revoke_credential(&generated.credential_id).unwrap());
    let reloaded = CredentialManager::from_storage(storage);
    assert!(reloaded.list_credentials().is_empty());
}

#[test]
fn stored_credentials_normalize_allowed_proxy_cidrs_on_load() {
    let (storage, credential_id) = credential_storage_with_proxy_cidr(" 10.0.0.0/24 ");

    let manager = CredentialManager::from_storage(storage);

    assert_eq!(manager.list_credentials()[0].credential_id, credential_id);
    assert_eq!(
        manager.list_credentials()[0].allowed_proxy_cidrs,
        ["10.0.0.0/24"]
    );
}

#[test]
fn stored_credentials_with_invalid_proxy_cidr_fail_closed() {
    let (storage, credential_id) = credential_storage_with_proxy_cidr("not-a-cidr");

    let manager = CredentialManager::from_storage(storage);

    assert!(manager.list_credentials().is_empty());
    let error = manager
        .install_initial_managed_credentials(&[])
        .unwrap_err();
    assert!(error.contains(&credential_id), "{error}");
    assert!(error.contains("invalid allowed_proxy_cidr"), "{error}");
}

#[test]
fn credential_storage_schema_remains_flat() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    manager.generate_credential(
        vec!["ops".to_owned()],
        true,
        vec!["10.0.0.0/24".to_owned()],
        Duration::from_secs(3600),
    );

    let serialized = storage.serialized.lock().clone().unwrap();
    let mut snapshot: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    let entry = snapshot.as_object().unwrap().values().next().unwrap();

    assert!(entry.get("grant").is_none());
    assert_eq!(entry["groups"][0], "ops");
    assert_eq!(entry["allowed_proxy_cidrs"][0], "10.0.0.0/24");
    assert_eq!(entry["allow_relay"], true);
    assert_eq!(entry["reusable"], true);

    snapshot
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("reusable");
    let legacy: HashMap<String, CredentialEntry> = serde_json::from_value(snapshot).unwrap();
    assert!(legacy.values().next().unwrap().grant.reusable);
}

#[test]
fn malformed_storage_is_fail_closed() {
    let storage = Arc::new(MemoryCredentialStorage {
        serialized: Mutex::new(Some("not json".to_owned())),
    });

    let manager = CredentialManager::from_storage(storage);

    assert!(manager.list_credentials().is_empty());
    assert!(manager.install_initial_managed_credentials(&[]).is_err());
}

#[test]
fn ephemeral_credentials_are_trusted_but_not_persisted_or_listed() {
    let storage = Arc::new(MemoryCredentialStorage::default());
    let manager = CredentialManager::from_storage(storage.clone());
    let private = StaticSecret::from([7u8; 32]);
    let public = *PublicKey::from(&private).as_bytes();

    let credential_id = manager
        .register_ephemeral_credential(public, vec!["ops".to_owned()])
        .unwrap();

    assert!(manager.is_pubkey_trusted(&public));
    let trusted = manager.get_trusted_pubkeys("network-secret");
    assert_eq!(trusted.len(), 1);
    let credential = trusted[0].credential.as_ref().unwrap();
    assert_eq!(credential.pubkey, public);
    assert_eq!(credential.groups, ["ops"]);
    assert!(!credential.allow_relay);
    assert!(credential.allowed_proxy_cidrs.is_empty());
    assert_eq!(credential.reusable, Some(false));
    assert!(manager.list_credentials().is_empty());
    assert!(storage.serialized.lock().is_none());

    assert!(manager.revoke_ephemeral_credential(credential_id));
    assert!(!manager.is_pubkey_trusted(&public));
    assert!(manager.get_trusted_pubkeys("network-secret").is_empty());
    assert!(storage.serialized.lock().is_none());
}

#[cfg(feature = "web-client")]
#[test]
fn managed_credentials_work_without_base_storage_and_expire_in_place() {
    let manager = CredentialManager::new();
    let active = managed_credential("active", 1, current_unix_timestamp() + 60);
    let expired = managed_credential("expired", 2, current_unix_timestamp() - 1);

    manager
        .install_initial_managed_credentials(&[active.clone(), expired])
        .unwrap();

    assert_eq!(manager.list_credentials().len(), 1);
    assert_eq!(manager.list_credentials()[0].credential_id, "active");
    let private_bytes: [u8; 32] = BASE64_STANDARD
        .decode(active.credential_secret)
        .unwrap()
        .try_into()
        .unwrap();
    let public = PublicKey::from(&StaticSecret::from(private_bytes));
    assert!(manager.is_pubkey_trusted(public.as_bytes()));

    let replacement = manager.validate_managed_credentials(&[]).unwrap();
    assert!(replacement.changed);
    assert!(CredentialManager::install_managed_credentials(replacement));
    assert!(manager.list_credentials().is_empty());
}

#[cfg(feature = "web-client")]
#[test]
fn pending_managed_replacement_reserves_ids_and_public_keys() {
    let manager = CredentialManager::new();
    let pending = managed_credential("pending", 5, current_unix_timestamp() + 60);
    let private_bytes: [u8; 32] = BASE64_STANDARD
        .decode(&pending.credential_secret)
        .unwrap()
        .try_into()
        .unwrap();
    let public = PublicKey::from(&StaticSecret::from(private_bytes));

    let replacement = manager
        .validate_managed_credentials(std::slice::from_ref(&pending))
        .unwrap();

    let error = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(60),
            credential_id: Some("pending".to_owned()),
            reusable: true,
        })
        .unwrap_err();
    assert!(error.contains("managed by configuration"));
    assert!(
        manager
            .register_ephemeral_credential(*public.as_bytes(), Vec::new())
            .is_err()
    );
    assert!(!manager.is_pubkey_trusted(public.as_bytes()));

    drop(replacement);
    assert!(
        manager
            .register_ephemeral_credential(*public.as_bytes(), Vec::new())
            .is_ok()
    );
}

#[cfg(feature = "web-client")]
#[test]
fn managed_and_base_credentials_must_be_disjoint() {
    let manager = CredentialManager::new();
    manager
        .install_initial_managed_credentials(&[managed_credential(
            "managed",
            3,
            current_unix_timestamp() + 60,
        )])
        .unwrap();

    let error = manager
        .generate_credential_with_options(CredentialCreateOptions {
            groups: Vec::new(),
            allow_relay: false,
            allowed_proxy_cidrs: Vec::new(),
            ttl: Duration::from_secs(60),
            credential_id: Some("managed".to_owned()),
            reusable: true,
        })
        .unwrap_err();
    assert!(error.contains("managed by configuration"));

    let generated =
        manager.generate_credential(Vec::new(), false, Vec::new(), Duration::from_secs(60));
    let conflicting = ManagedCredentialConfig {
        credential_id: "other".to_owned(),
        credential_secret: generated.secret,
        ..managed_credential("other", 4, current_unix_timestamp() + 60)
    };
    let error = manager
        .validate_managed_credentials(&[conflicting])
        .err()
        .unwrap();
    assert_eq!(error, "credential public key is already registered");
    // 拒绝替换后原有状态应保持有效。
    assert!(
        manager
            .list_credentials()
            .iter()
            .any(|info| info.credential_id == "managed")
    );
}
