//! Post-Quantum & Post-Algebraic-Math Triple Keyring:
//! 1. Classical: `Ed25519` (elliptic curve)
//! 2. NIST FIPS 204: `ML-DSA-65` (Module-Lattice)
//! 3. NIST FIPS 205: `SLH-DSA-SHA2-128f` (Stateless Hash-Based — relies purely on SHA-256 preimages!)

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{
    Signature as EdSig, Signer as EdSigner, SigningKey, Verifier as EdVerifier, VerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as F204SerDes, Signer as F204Signer, Verifier as F204Verifier};
use fips205::slh_dsa_sha2_128f;
use fips205::traits::{SerDes as F205SerDes, Signer as F205Signer, Verifier as F205Verifier};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

pub const SIGNING_CONTEXT: &[u8] = b"open-immune-rail-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriplePublicKeys {
    pub ed25519_pub_hex: String,
    pub ml_dsa_65_pub_b64: String,
    pub slh_dsa_128f_pub_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TripleSignature {
    pub ed25519_sig_hex: String,
    pub ml_dsa_65_sig_b64: String,
    pub slh_dsa_128f_sig_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedKeyringJson {
    ed25519_sk_hex: String,
    ml_dsa_65_pk_b64: String,
    ml_dsa_65_sk_b64: String,
    slh_dsa_128f_pk_b64: String,
    slh_dsa_128f_sk_b64: String,
}

pub struct TripleKeyring {
    ed_sk: SigningKey,
    ml_pk: ml_dsa_65::PublicKey,
    ml_sk: ml_dsa_65::PrivateKey,
    slh_pk: slh_dsa_sha2_128f::PublicKey,
    slh_sk: slh_dsa_sha2_128f::PrivateKey,
}

impl TripleKeyring {
    /// Generate a fresh Triple-Anchor (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128f`) keyring.
    pub fn generate() -> Result<Self> {
        let ed_sk = SigningKey::generate(&mut OsRng);
        let (ml_pk, ml_sk) = ml_dsa_65::try_keygen()
            .map_err(|e| anyhow!("FIPS 204 ML-DSA-65 keygen failed: {e}"))?;
        let (slh_pk, slh_sk) = slh_dsa_sha2_128f::try_keygen()
            .map_err(|e| anyhow!("FIPS 205 SLH-DSA-SHA2-128f keygen failed: {e}"))?;
        Ok(Self {
            ed_sk,
            ml_pk,
            ml_sk,
            slh_pk,
            slh_sk,
        })
    }

    /// Load an existing keyring from `path` or generate and persist a durable one.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed reading keyring {}", path.display()))?;
            let parsed: PersistedKeyringJson = serde_json::from_str(&raw)?;
            let ed_bytes = hex::decode(&parsed.ed25519_sk_hex)?;
            if ed_bytes.len() != 32 {
                bail!("invalid ed25519 secret key length");
            }
            let mut ed_arr = [0u8; 32];
            ed_arr.copy_from_slice(&ed_bytes);
            let ed_sk = SigningKey::from_bytes(&ed_arr);

            let ml_pk_vec = B64.decode(&parsed.ml_dsa_65_pk_b64)?;
            let ml_pk_arr: [u8; ml_dsa_65::PK_LEN] = ml_pk_vec
                .try_into()
                .map_err(|_| anyhow!("invalid ML-DSA-65 public key length"))?;
            let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pk_arr)
                .map_err(|e| anyhow!("ML-DSA-65 pk decode error: {e}"))?;

            let ml_sk_vec = B64.decode(&parsed.ml_dsa_65_sk_b64)?;
            let ml_sk_arr: [u8; ml_dsa_65::SK_LEN] = ml_sk_vec
                .try_into()
                .map_err(|_| anyhow!("invalid ML-DSA-65 secret key length"))?;
            let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(ml_sk_arr)
                .map_err(|e| anyhow!("ML-DSA-65 sk decode error: {e}"))?;

            let slh_pk_vec = B64.decode(&parsed.slh_dsa_128f_pk_b64)?;
            let slh_pk_arr: [u8; slh_dsa_sha2_128f::PK_LEN] = slh_pk_vec
                .try_into()
                .map_err(|_| anyhow!("invalid SLH-DSA-128f public key length"))?;
            let slh_pk = slh_dsa_sha2_128f::PublicKey::try_from_bytes(slh_pk_arr)
                .map_err(|e| anyhow!("SLH-DSA-128f pk decode error: {e}"))?;

            let slh_sk_vec = B64.decode(&parsed.slh_dsa_128f_sk_b64)?;
            let slh_sk_arr: [u8; slh_dsa_sha2_128f::SK_LEN] = slh_sk_vec
                .try_into()
                .map_err(|_| anyhow!("invalid SLH-DSA-128f secret key length"))?;
            let slh_sk = slh_dsa_sha2_128f::PrivateKey::try_from_bytes(slh_sk_arr)
                .map_err(|e| anyhow!("SLH-DSA-128f sk decode error: {e}"))?;

            return Ok(Self {
                ed_sk,
                ml_pk,
                ml_sk,
                slh_pk,
                slh_sk,
            });
        }

        let kr = Self::generate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let doc = PersistedKeyringJson {
            ed25519_sk_hex: hex::encode(kr.ed_sk.to_bytes()),
            ml_dsa_65_pk_b64: B64.encode(kr.ml_pk.clone().into_bytes()),
            ml_dsa_65_sk_b64: B64.encode(kr.ml_sk.clone().into_bytes()),
            slh_dsa_128f_pk_b64: B64.encode(kr.slh_pk.clone().into_bytes()),
            slh_dsa_128f_sk_b64: B64.encode(kr.slh_sk.clone().into_bytes()),
        };
        // Never replace a key created concurrently by a second process.
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(serde_json::to_string_pretty(&doc)?.as_bytes())?;
        file.sync_all()?;
        Ok(kr)
    }

    pub fn public_keys(&self) -> TriplePublicKeys {
        TriplePublicKeys {
            ed25519_pub_hex: hex::encode(self.ed_sk.verifying_key().to_bytes()),
            ml_dsa_65_pub_b64: B64.encode(self.ml_pk.clone().into_bytes()),
            slh_dsa_128f_pub_b64: B64.encode(self.slh_pk.clone().into_bytes()),
        }
    }

    /// Sign `msg` simultaneously with Ed25519, ML-DSA-65 (FIPS 204), and SLH-DSA-SHA2-128f (FIPS 205).
    pub fn sign(&self, msg: &[u8]) -> Result<TripleSignature> {
        let ed_sig = self.ed_sk.sign(msg);
        let ml_sig = self
            .ml_sk
            .try_sign(msg, SIGNING_CONTEXT)
            .map_err(|e| anyhow!("FIPS 204 ML-DSA-65 sign error: {e}"))?;
        let slh_sig = self
            .slh_sk
            .try_sign(msg, SIGNING_CONTEXT, true)
            .map_err(|e| anyhow!("FIPS 205 SLH-DSA-128f sign error: {e}"))?;

        Ok(TripleSignature {
            ed25519_sig_hex: hex::encode(ed_sig.to_bytes()),
            ml_dsa_65_sig_b64: B64.encode(ml_sig),
            slh_dsa_128f_sig_b64: B64.encode(slh_sig),
        })
    }
}

/// Verify ALL THREE signatures (`Ed25519` AND `ML-DSA-65` AND `SLH-DSA-SHA2-128f`).
/// Fails closed if ANY one of the three cryptographic families fails verification.
pub fn verify_triple_signature(
    msg: &[u8],
    sig: &TripleSignature,
    pks: &TriplePublicKeys,
) -> Result<()> {
    // 1. Classical Ed25519
    let ed_pk_bytes = hex::decode(&pks.ed25519_pub_hex)?;
    let ed_pk_arr: [u8; 32] = ed_pk_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ed25519 pk len"))?;
    let ed_vk = VerifyingKey::from_bytes(&ed_pk_arr)?;
    let ed_sig_bytes = hex::decode(&sig.ed25519_sig_hex)?;
    let ed_sig_arr: [u8; 64] = ed_sig_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ed25519 sig len"))?;
    ed_vk
        .verify(msg, &EdSig::from_bytes(&ed_sig_arr))
        .map_err(|e| anyhow!("Ed25519 verification failed: {e}"))?;

    // 2. NIST FIPS 204 ML-DSA-65 (Module-Lattice)
    let ml_pk_vec = B64.decode(&pks.ml_dsa_65_pub_b64)?;
    let ml_pk_arr: [u8; ml_dsa_65::PK_LEN] = ml_pk_vec
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 pk len"))?;
    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pk_arr)
        .map_err(|e| anyhow!("ML-DSA-65 pk decode failed: {e}"))?;
    let ml_sig_vec = B64.decode(&sig.ml_dsa_65_sig_b64)?;
    let ml_sig_arr: [u8; ml_dsa_65::SIG_LEN] = ml_sig_vec
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 sig len"))?;
    if !ml_pk.verify(msg, &ml_sig_arr, SIGNING_CONTEXT) {
        bail!("FIPS 204 ML-DSA-65 lattice signature verification failed");
    }

    // 3. NIST FIPS 205 SLH-DSA-SHA2-128f (Stateless Hash-Based — SHA-256 preimage security)
    let slh_pk_vec = B64.decode(&pks.slh_dsa_128f_pub_b64)?;
    let slh_pk_arr: [u8; slh_dsa_sha2_128f::PK_LEN] = slh_pk_vec
        .try_into()
        .map_err(|_| anyhow!("invalid SLH-DSA-128f pk len"))?;
    let slh_pk = slh_dsa_sha2_128f::PublicKey::try_from_bytes(slh_pk_arr)
        .map_err(|e| anyhow!("SLH-DSA-128f pk decode failed: {e}"))?;
    let slh_sig_vec = B64.decode(&sig.slh_dsa_128f_sig_b64)?;
    let slh_sig_arr: [u8; slh_dsa_sha2_128f::SIG_LEN] = slh_sig_vec
        .try_into()
        .map_err(|_| anyhow!("invalid SLH-DSA-128f sig len"))?;
    if !slh_pk.verify(msg, &slh_sig_arr, SIGNING_CONTEXT) {
        bail!("FIPS 205 SLH-DSA-SHA2-128f hash-based signature verification failed");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triple_pqc_signatures_verify_and_reject_any_single_family_tamper() {
        let kr = TripleKeyring::generate().unwrap();
        let pks = kr.public_keys();
        let msg = b"forensic-event-sha256-anchor-2026-12-13";
        let sig = kr.sign(msg).unwrap();

        verify_triple_signature(msg, &sig, &pks).unwrap();
        assert!(verify_triple_signature(b"tampered", &sig, &pks).is_err());

        // Corrupt ONLY the FIPS 205 SLH-DSA signature -> must fail closed!
        let mut bad_slh = sig.clone();
        bad_slh.slh_dsa_128f_sig_b64 = B64.encode(vec![0u8; slh_dsa_sha2_128f::SIG_LEN]);
        assert!(verify_triple_signature(msg, &bad_slh, &pks).is_err());

        // Corrupt ONLY the FIPS 204 ML-DSA-65 signature -> must fail closed!
        let mut bad_ml = sig;
        bad_ml.ml_dsa_65_sig_b64 = B64.encode(vec![0u8; ml_dsa_65::SIG_LEN]);
        assert!(verify_triple_signature(msg, &bad_ml, &pks).is_err());
    }
}
