//! Reversible tokenization vault.
//!
//! Design (see the OTV design doc, "Vault tokens"):
//!
//! * **Envelope encryption** – each value is encrypted with a data-encryption
//!   key (DEK, AES-256-GCM). DEKs are generated in-process and immediately
//!   wrapped by a key-encryption key (KEK). In production the KEK lives in a
//!   KMS/HSM; this MVP takes it as 32 raw bytes behind the [`Kek`] type so
//!   the boundary is explicit.
//! * **Nonce-safety rotation** – GCM with random 96-bit nonces must stay well
//!   below 2^32 encryptions per key (NIST SP 800-38D §8.3). The active DEK is
//!   retired after [`DEFAULT_MAX_DEK_USES`] = 2^30 encryptions and a fresh
//!   one is generated. Old DEKs remain available for decryption.
//! * **Ciphertext binding** – the token string is used as GCM associated
//!   data, so a ciphertext cannot be swapped onto another token.
//! * **Deterministic lookup without plaintext** – an HMAC-SHA256 blind index
//!   (separate key) maps `(kind, value)` to an existing token, so the same
//!   card number always yields the same token (joins keep working) while the
//!   vault never stores plaintext or unkeyed hashes.
//! * **Random tokens** – tokens are 96 random bits, so they leak nothing
//!   about the value (unlike FPE with a preserved BIN/last-4, which also
//!   violates the FF1 minimum domain size for PANs).

use std::collections::HashMap;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::detect::PiiKind;

/// Encryptions allowed per DEK before rotation (2^30).
pub const DEFAULT_MAX_DEK_USES: u64 = 1 << 30;

/// Errors returned by the vault.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// The token is unknown to this vault.
    #[error("unknown token")]
    UnknownToken,
    /// Authenticated decryption failed (tampering or wrong key).
    #[error("decryption failed")]
    Crypto,
}

/// Key-encryption key. Stand-in for a KMS/HSM handle.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Kek([u8; 32]);

impl Kek {
    /// Wrap raw key bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generate a random KEK (tests / demos only).
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k);
        Self(k)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.0).expect("32-byte key")
    }

    fn wrap(&self, dek_id: u32, dek: &[u8; 32]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = dek_aad(dek_id);
        let ct = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: dek,
                    aad: &aad,
                },
            )
            .expect("encryption cannot fail");
        [nonce.as_slice(), &ct].concat()
    }

    fn unwrap(&self, dek_id: u32, wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if wrapped.len() < 12 {
            return Err(VaultError::Crypto);
        }
        let (nonce, ct) = wrapped.split_at(12);
        let aad = dek_aad(dek_id);
        let pt = Zeroizing::new(
            self.cipher()
                .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| VaultError::Crypto)?,
        );
        let mut out = Zeroizing::new([0u8; 32]);
        if pt.len() != 32 {
            return Err(VaultError::Crypto);
        }
        out.copy_from_slice(&pt);
        Ok(out)
    }
}

fn dek_aad(id: u32) -> Vec<u8> {
    [b"otv-dek-v1:".as_slice(), &id.to_be_bytes()].concat()
}

struct Record {
    dek_id: u32,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

struct Inner {
    /// Wrapped DEKs by id. This is what would be persisted.
    wrapped_deks: HashMap<u32, Vec<u8>>,
    active_id: u32,
    active_key: Zeroizing<[u8; 32]>,
    active_uses: u64,
    records: HashMap<String, Record>,
    index: HashMap<[u8; 32], String>,
}

/// In-memory tokenization vault. `Sync`; share it behind an `Arc`.
pub struct Vault {
    kek: Kek,
    index_key: Zeroizing<[u8; 32]>,
    max_dek_uses: u64,
    inner: Mutex<Inner>,
}

impl Vault {
    /// Create a vault with the given KEK and blind-index key.
    pub fn new(kek: Kek, index_key: [u8; 32]) -> Self {
        Self::with_max_dek_uses(kek, index_key, DEFAULT_MAX_DEK_USES)
    }

    /// Like [`Vault::new`] with a custom rotation threshold (useful in tests).
    pub fn with_max_dek_uses(kek: Kek, index_key: [u8; 32], max_dek_uses: u64) -> Self {
        assert!(max_dek_uses > 0, "max_dek_uses must be positive");
        let (key, wrapped) = new_dek(&kek, 1);
        Self {
            kek,
            index_key: Zeroizing::new(index_key),
            max_dek_uses,
            inner: Mutex::new(Inner {
                wrapped_deks: HashMap::from([(1, wrapped)]),
                active_id: 1,
                active_key: key,
                active_uses: 0,
                records: HashMap::new(),
                index: HashMap::new(),
            }),
        }
    }

    /// Tokenize `value`. Returns the existing token if this `(kind, value)`
    /// was tokenized before.
    pub fn tokenize(&self, kind: PiiKind, value: &str) -> String {
        let idx = self.blind_index(kind, value);
        let mut inner = self.inner.lock().expect("vault mutex poisoned");
        if let Some(tok) = inner.index.get(&idx) {
            return tok.clone();
        }
        if inner.active_uses >= self.max_dek_uses {
            let id = inner.active_id + 1;
            let (key, wrapped) = new_dek(&self.kek, id);
            inner.wrapped_deks.insert(id, wrapped);
            inner.active_id = id;
            inner.active_key = key;
            inner.active_uses = 0;
        }
        let mut rnd = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let token = format!(
            "tok_{}_{}",
            kind.label().to_ascii_lowercase(),
            hex::encode(rnd)
        );

        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(inner.active_key.as_slice()).expect("32-byte key");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: value.as_bytes(),
                    aad: token.as_bytes(),
                },
            )
            .expect("encryption cannot fail");
        inner.active_uses += 1;
        let dek_id = inner.active_id;
        inner.records.insert(
            token.clone(),
            Record {
                dek_id,
                nonce,
                ciphertext,
            },
        );
        inner.index.insert(idx, token.clone());
        token
    }

    /// Recover the original value. Callers must enforce authorization
    /// *before* calling this (policy engine, purpose binding, audit).
    pub fn detokenize(&self, token: &str) -> Result<Zeroizing<String>, VaultError> {
        let inner = self.inner.lock().expect("vault mutex poisoned");
        let rec = inner.records.get(token).ok_or(VaultError::UnknownToken)?;
        let key = if rec.dek_id == inner.active_id {
            inner.active_key.clone()
        } else {
            let wrapped = inner
                .wrapped_deks
                .get(&rec.dek_id)
                .ok_or(VaultError::Crypto)?;
            self.kek.unwrap(rec.dek_id, wrapped)?
        };
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).expect("32-byte key");
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&rec.nonce),
                Payload {
                    msg: &rec.ciphertext,
                    aad: token.as_bytes(),
                },
            )
            .map_err(|_| VaultError::Crypto)?;
        String::from_utf8(pt)
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Crypto)
    }

    /// Id of the DEK currently used for new encryptions.
    pub fn active_dek_id(&self) -> u32 {
        self.inner.lock().expect("vault mutex poisoned").active_id
    }

    /// Number of stored tokens.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("vault mutex poisoned")
            .records
            .len()
    }

    /// `true` if no tokens are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn blind_index(&self, kind: PiiKind, value: &str) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(self.index_key.as_slice()).expect("any key size");
        mac.update(kind.label().as_bytes());
        mac.update(&[0]);
        mac.update(value.as_bytes());
        mac.finalize().into_bytes().into()
    }

    #[cfg(test)]
    fn corrupt(&self, token: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.records.get_mut(token).unwrap().ciphertext[0] ^= 1;
    }
}

fn new_dek(kek: &Kek, id: u32) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(key.as_mut_slice());
    let wrapped = kek.wrap(id, &key);
    (key, wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(max: u64) -> Vault {
        Vault::with_max_dek_uses(Kek::generate(), [7u8; 32], max)
    }

    #[test]
    fn roundtrip_and_token_shape() {
        let v = vault(DEFAULT_MAX_DEK_USES);
        let t = v.tokenize(PiiKind::CardNumber, "4111111111111111");
        assert!(t.starts_with("tok_card_"));
        assert!(!t.contains("1111"));
        assert_eq!(v.detokenize(&t).unwrap().as_str(), "4111111111111111");
    }

    #[test]
    fn deterministic_per_kind_and_value() {
        let v = vault(DEFAULT_MAX_DEK_USES);
        let a = v.tokenize(PiiKind::Phone, "010-1234-5678");
        let b = v.tokenize(PiiKind::Phone, "010-1234-5678");
        let c = v.tokenize(PiiKind::Email, "010-1234-5678");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn rotates_dek_and_old_tokens_still_decrypt() {
        let v = vault(2);
        let toks: Vec<_> = (0..5)
            .map(|i| v.tokenize(PiiKind::Email, &format!("u{i}@x.io")))
            .collect();
        assert_eq!(v.active_dek_id(), 3); // 2 + 2 + 1
        for (i, t) in toks.iter().enumerate() {
            assert_eq!(v.detokenize(t).unwrap().as_str(), format!("u{i}@x.io"));
        }
    }

    #[test]
    fn tampering_is_detected() {
        let v = vault(DEFAULT_MAX_DEK_USES);
        let t = v.tokenize(PiiKind::Rrn, "900101-1234567");
        v.corrupt(&t);
        assert!(matches!(v.detokenize(&t), Err(VaultError::Crypto)));
        assert!(matches!(
            v.detokenize("tok_rrn_nope"),
            Err(VaultError::UnknownToken)
        ));
    }
}
