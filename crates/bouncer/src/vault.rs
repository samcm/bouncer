use crate::config::VaultConfig;
use crate::store::{SealedSecret, Store};
use anyhow::{Context, bail};
use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rmcp::transport::auth::{AuthError, CredentialStore, StoredCredentials};
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Vault {
    store: Arc<Store>,
    cipher: XChaCha20Poly1305,
}

impl Vault {
    pub fn from_config(store: Arc<Store>, cfg: &VaultConfig) -> anyhow::Result<Self> {
        let key_hex = Zeroizing::new(
            std::env::var(&cfg.key_env)
                .with_context(|| format!("vault key env '{}' is not set", cfg.key_env))?,
        );
        Self::new(store, key_hex.trim())
    }

    pub fn new(store: Arc<Store>, key_hex: &str) -> anyhow::Result<Self> {
        let key = Zeroizing::new(hex::decode(key_hex).context("vault key is not valid hex")?);
        if key.len() != 32 {
            bail!("vault key must be 32 bytes (64 hex chars)");
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&key).context("invalid vault key")?;
        Ok(Self { store, cipher })
    }

    pub fn generate_key() -> String {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::RngExt::fill(&mut rand::rng(), &mut key[..]);
        hex::encode(*key)
    }

    pub fn put(&self, name: &str, value: &[u8]) -> anyhow::Result<()> {
        let nonce = XNonce::generate();
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: value,
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to encrypt vault secret"))?;
        self.store.put_secret(
            name,
            &SealedSecret {
                nonce: nonce.to_vec(),
                ciphertext,
            },
        )
    }

    pub fn get(&self, name: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(sealed) = self.store.get_secret(name)? else {
            return Ok(None);
        };
        let nonce = XNonce::try_from(sealed.nonce.as_slice())
            .map_err(|_| anyhow::anyhow!("vault secret '{name}' has a malformed nonce"))?;
        let plain = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed.ciphertext,
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("vault secret '{name}' failed to decrypt (wrong key or tampered)")
            })?;
        Ok(Some(Zeroizing::new(plain)))
    }

    pub fn get_string(&self, name: &str) -> anyhow::Result<Option<Zeroizing<String>>> {
        self.get(name)?
            .map(|bytes| {
                String::from_utf8(bytes.to_vec())
                    .map(Zeroizing::new)
                    .map_err(|_| anyhow::anyhow!("vault secret '{name}' is not UTF-8"))
            })
            .transpose()
    }

    pub fn delete(&self, name: &str) -> anyhow::Result<bool> {
        self.store.delete_secret(name)
    }

    pub fn names(&self) -> anyhow::Result<Vec<String>> {
        self.store.secret_names()
    }
}

pub fn oauth_secret_name(connector: &str) -> String {
    format!("oauth:{connector}")
}

/// Persists an MCP connector's OAuth client registration and tokens encrypted in the vault.
pub struct VaultCredentialStore {
    vault: Arc<Vault>,
    name: String,
}

impl VaultCredentialStore {
    pub fn new(vault: Arc<Vault>, connector: &str) -> Self {
        Self {
            vault,
            name: oauth_secret_name(connector),
        }
    }
}

#[async_trait]
impl CredentialStore for VaultCredentialStore {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        let Some(raw) = self
            .vault
            .get(&self.name)
            .map_err(|e| AuthError::InternalError(e.to_string()))?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|_| AuthError::InternalError("stored OAuth credentials are malformed".into()))
    }

    async fn save(&self, credentials: StoredCredentials) -> Result<(), AuthError> {
        let raw = Zeroizing::new(
            serde_json::to_vec(&credentials)
                .map_err(|e| AuthError::InternalError(e.to_string()))?,
        );
        self.vault
            .put(&self.name, &raw)
            .map_err(|e| AuthError::InternalError(e.to_string()))
    }

    async fn clear(&self) -> Result<(), AuthError> {
        self.vault
            .delete(&self.name)
            .map(|_| ())
            .map_err(|e| AuthError::InternalError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn vault(store: &Arc<Store>, key: &str) -> Vault {
        Vault::new(store.clone(), key).expect("vault")
    }

    #[test]
    fn round_trips_and_fails_closed_on_wrong_key_or_swapped_rows() {
        let tmp = NamedTempFile::new().expect("tmp");
        let store = Arc::new(Store::open(tmp.path()).expect("store"));
        let key = Vault::generate_key();
        let v = vault(&store, &key);
        v.put("alpha", b"secret-a").expect("put");
        v.put("beta", b"secret-b").expect("put");
        assert_eq!(
            v.get("alpha").expect("get").as_deref().map(Vec::as_slice),
            Some(&b"secret-a"[..])
        );
        assert_eq!(v.names().expect("names"), vec!["alpha", "beta"]);

        let raw = store.get_secret("alpha").expect("raw").expect("row");
        assert!(!raw.ciphertext.windows(8).any(|w| w == b"secret-a"));

        assert!(vault(&store, &Vault::generate_key()).get("alpha").is_err());

        let beta = store.get_secret("beta").expect("raw").expect("row");
        store.put_secret("alpha", &beta).expect("swap");
        assert!(v.get("alpha").is_err());

        assert!(Vault::new(store, "abcd").is_err());
    }
}
