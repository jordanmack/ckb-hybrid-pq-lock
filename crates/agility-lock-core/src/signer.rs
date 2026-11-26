//! Off-chain key generation and signing for the hybrid lock.
use crate::{LOCK_LEN, PUBKEYS_LEN, SighashAll, lock_range, pubkey_hash};
use agility_crypto::{
    HAETAE_PK_LEN, HAETAE_SIG_LEN, HAETAE_SK_LEN, QRUOV_PK_LEN, QRUOV_SIG_LEN, QRUOV_SK_LEN,
    haetae_keypair, haetae_sign, qruov_keypair, qruov_sign,
};
use std::boxed::Box;
use std::vec::Vec;

/// Key file: magic || haetae_seed (32) || qruov_seed (32). Both key pairs
/// are derived again from the seeds when loaded.
pub const KEY_FILE_MAGIC: &[u8; 8] = b"AGILITY1";
pub const KEY_FILE_LEN: usize = 8 + 32 + 32;

#[derive(Debug)]
pub enum SignerError {
    Random,
    Crypto(agility_crypto::Error),
    KeyFile,
    MissingWitness(usize),
    Lock(crate::Error),
}

impl core::fmt::Display for SignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SignerError {}

impl From<agility_crypto::Error> for SignerError {
    fn from(e: agility_crypto::Error) -> Self {
        SignerError::Crypto(e)
    }
}

pub struct HybridKey {
    seeds: [u8; 64],
    haetae_pk: Box<[u8; HAETAE_PK_LEN]>,
    haetae_sk: Box<[u8; HAETAE_SK_LEN]>,
    qruov_pk: Box<[u8; QRUOV_PK_LEN]>,
    qruov_sk: [u8; QRUOV_SK_LEN],
}

fn random<const N: usize>() -> Result<[u8; N], SignerError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| SignerError::Random)?;
    Ok(b)
}

impl HybridKey {
    pub fn generate() -> Result<Self, SignerError> {
        Self::from_seeds(&random::<64>()?)
    }

    /// Derive both key pairs from 64 seed bytes (HAETAE seed || QR-UOV seed).
    pub fn from_seeds(seeds: &[u8; 64]) -> Result<Self, SignerError> {
        let mut haetae_pk = Box::new([0u8; HAETAE_PK_LEN]);
        let mut haetae_sk = Box::new([0u8; HAETAE_SK_LEN]);
        let mut qruov_pk = Box::new([0u8; QRUOV_PK_LEN]);
        let mut qruov_sk = [0u8; QRUOV_SK_LEN];
        haetae_keypair(
            seeds[..32].try_into().unwrap(),
            &mut haetae_pk,
            &mut haetae_sk,
        )?;
        qruov_keypair(
            seeds[32..].try_into().unwrap(),
            &mut qruov_pk,
            &mut qruov_sk,
        )?;
        Ok(HybridKey {
            seeds: *seeds,
            haetae_pk,
            haetae_sk,
            qruov_pk,
            qruov_sk,
        })
    }

    pub fn to_key_file(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(KEY_FILE_LEN);
        v.extend_from_slice(KEY_FILE_MAGIC);
        v.extend_from_slice(&self.seeds);
        v
    }

    pub fn from_key_file(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() != KEY_FILE_LEN || &bytes[..8] != KEY_FILE_MAGIC {
            return Err(SignerError::KeyFile);
        }
        Self::from_seeds(bytes[8..].try_into().unwrap())
    }

    pub fn haetae_pk(&self) -> &[u8] {
        &self.haetae_pk[..]
    }

    pub fn qruov_pk(&self) -> &[u8] {
        &self.qruov_pk[..]
    }

    /// The 32-byte lock args.
    pub fn args(&self) -> [u8; 32] {
        pubkey_hash(&self.haetae_pk[..], &self.qruov_pk[..])
    }

    /// Both public keys, as they appear at the start of the lock payload.
    pub fn pubkeys(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(PUBKEYS_LEN);
        v.extend_from_slice(&self.haetae_pk[..]);
        v.extend_from_slice(&self.qruov_pk[..]);
        v
    }

    /// Sign a 32-byte message with both schemes and return the full lock payload.
    pub fn sign_message(&self, message: &[u8; 32]) -> Result<Vec<u8>, SignerError> {
        let mut hs = [0u8; HAETAE_SIG_LEN];
        haetae_sign(&self.haetae_sk, message, &random::<32>()?, &mut hs)?;
        let mut qs = [0u8; QRUOV_SIG_LEN];
        qruov_sign(&self.qruov_sk, message, &random::<96>()?, &mut qs)?;
        let mut lock = self.pubkeys();
        lock.extend_from_slice(&hs);
        lock.extend_from_slice(&qs);
        debug_assert_eq!(lock.len(), LOCK_LEN);
        Ok(lock)
    }
}

/// Sign one script group in place.
///
/// `witnesses` are the serialized transaction witnesses. `group_indices` are
/// the input indices that use this lock (first one carries the signature).
/// The first group witness must already be a `WitnessArgs` whose lock is
/// [`LOCK_LEN`] bytes (any content); it is replaced with the signed payload.
pub fn sign_group(
    key: &HybridKey,
    tx_hash: &[u8; 32],
    witnesses: &mut [Vec<u8>],
    group_indices: &[usize],
    inputs_len: usize,
) -> Result<[u8; 32], SignerError> {
    let first = *group_indices
        .first()
        .ok_or(SignerError::Lock(crate::Error::LockLength))?;
    let range = lock_range(
        witnesses
            .get(first)
            .ok_or(SignerError::MissingWitness(first))?,
    )
    .map_err(SignerError::Lock)?;
    let mut h = SighashAll::new(tx_hash);
    h.add_zeroed_witness(&witnesses[first], range.clone());
    for &i in &group_indices[1..] {
        // The lock fails when a group witness is missing, so refuse to sign.
        let w = witnesses.get(i).ok_or(SignerError::MissingWitness(i))?;
        h.add_witness(w);
    }
    for w in witnesses.iter().skip(inputs_len) {
        h.add_witness(w);
    }
    let message = h.finish();
    let lock = key.sign_message(&message)?;
    witnesses[first][range].copy_from_slice(&lock);
    Ok(message)
}
