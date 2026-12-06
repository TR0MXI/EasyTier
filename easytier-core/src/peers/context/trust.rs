use super::*;

pub(crate) struct PeerTrust {
    pub(super) config: CoreRuntimeConfigStore,
    pub(super) credentials: Arc<CredentialManager>,
    pub(super) trusted_keys: Arc<TrustedKeyMapManager>,
}

impl PeerTrust {
    pub(crate) fn is_pubkey_trusted(&self, pubkey: &[u8], network_name: &str) -> bool {
        if self.trusted_keys.verify_trusted_key(pubkey, network_name) {
            return true;
        }
        network_name
            == self
                .config
                .snapshot()
                .peer
                .runtime
                .network_identity
                .network_name
            && self.credentials.is_pubkey_trusted(pubkey)
    }

    pub(crate) fn is_pubkey_trusted_with_source(
        &self,
        pubkey: &[u8],
        network_name: &str,
        source: TrustedKeySource,
    ) -> bool {
        self.trusted_keys
            .verify_trusted_key_with_source(pubkey, network_name, Some(source))
    }

    pub(crate) fn list_trusted_keys(
        &self,
        network_name: &str,
    ) -> Vec<(Vec<u8>, TrustedKeyMetadata)> {
        self.trusted_keys.list_trusted_keys(network_name)
    }

    pub(crate) fn trusted_credential_pubkeys(
        &self,
        network_secret: &str,
    ) -> Vec<TrustedCredentialPubkeyProof> {
        self.credentials.get_trusted_pubkeys(network_secret)
    }

    pub(crate) fn remove_expired_credentials(&self) -> bool {
        self.credentials.remove_expired_credentials()
    }

    pub(crate) fn update_trusted_keys(&self, keys: TrustedKeyMap, network_name: &str) {
        self.trusted_keys.update_trusted_keys(network_name, keys);
    }

    pub(crate) fn remove_trusted_keys(&self, network_name: &str) {
        self.trusted_keys.remove_trusted_keys(network_name);
    }

    pub(crate) fn credential_manager(&self) -> Arc<CredentialManager> {
        self.credentials.clone()
    }

    pub(crate) fn credentials_fingerprint(&self) -> (u64, i64) {
        self.credentials.fingerprint()
    }
}
