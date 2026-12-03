//! Log entries and their signatures.
//!
//! Every record in the public log is an [`Entry`] signed by the key of the
//! organisation (or Batach service) that made it. The signature covers a
//! domain-separated encoding of the entry, so a signature made for one
//! purpose cannot be replayed as another.
//!
//! The encoding is JSON with fields in declaration order and no maps, which
//! makes it deterministic for this crate. A formal byte-level specification
//! must be published before the first real manufacturer, so third-party
//! verifiers in other languages can reproduce it exactly.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::commitment::CommitmentParams;
use crate::state::{Actor, ItemAction};
use crate::verdict::Verdict;
use crate::{BatchId, OrgId, ProductId, PublicId, UnixMillis};

/// Prefix mixed into every signed message.
const SIGNING_CONTEXT: &[u8] = b"batach-entry-v1\n";

/// Current entry format version.
pub const ENTRY_VERSION: u8 = 1;

/// Largest number of items one entry may cover. Keeps every entry well under
/// the 64 KiB limit of a C2SP tlog-tiles entry bundle.
pub const MAX_ITEMS_PER_ENTRY: usize = 2000;

/// Largest encoded size of one log leaf, imposed by tlog-tiles entry bundles.
pub const MAX_LEAF_BYTES: usize = u16::MAX as usize;

/// How a batch's items are labelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Carrier {
    ScratchOff,
    PlainQr,
    Nfc,
}

/// What a lab found when it tested a sample bought from a shop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleOutcome {
    Passed,
    Failed,
    Inconclusive,
}

/// Who signed an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntrySigner {
    /// A manufacturer or retailer, signing with its organisation key.
    Org { org: OrgId },
    /// Batach's registry admin key(s), for approvals and key rotation.
    Admin,
    /// Batach's service key, for scans and consumer actions.
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EntryBody {
    // Registry
    ManufacturerApproved {
        org: OrgId,
        legal_name: String,
        cac_number: Option<String>,
    },
    /// Replace the registry admin key set, for example moving from the pilot
    /// KMS key to three hardware tokens with a threshold of two.
    AdminKeysRotated {
        keys: Vec<String>,
        threshold: u8,
    },
    OrgKeyAdded {
        org: OrgId,
        key_id: String,
        public_key: String,
    },
    OrgKeyRevoked {
        org: OrgId,
        key_id: String,
    },
    RetailerInvited {
        manufacturer: OrgId,
        retailer: OrgId,
    },
    RetailerAccepted {
        manufacturer: OrgId,
        retailer: OrgId,
    },

    // Catalogue
    ProductCreated {
        product: ProductId,
        content_hash: String,
    },
    ProductUpdated {
        product: ProductId,
        content_hash: String,
    },

    // Batches
    BatchCreated {
        batch: BatchId,
        product: ProductId,
        /// None for a label run: labels printed before filling, whose lots
        /// and dates are set by [`EntryBody::BatchSplit`] for each fill.
        manufactured_on: Option<String>,
        expires_on: Option<String>,
        carrier: Carrier,
        quantity_cap: u32,
        /// Merkle root over the batch item list (public IDs and commitments).
        items_root: String,
        commitment_params: CommitmentParams,
    },
    BatchActivated {
        batch: BatchId,
    },
    /// Give a range of a label run's items (by their number in the batch, for
    /// example the rolls used on one fill) their own lot. The range becomes a
    /// new batch with the dates of that fill, activated like any other. The
    /// items keep their place in the run's published item list.
    BatchSplit {
        batch: BatchId,
        new_batch: BatchId,
        manufactured_on: String,
        expires_on: Option<String>,
        /// First and last item number, inclusive, counting from 1.
        from_seq: u32,
        to_seq: u32,
    },
    BatchRecalled {
        batch: BatchId,
        reason: String,
        /// ISO 3166-1 code of the one country the recall applies in, when
        /// the regulator of a country the product is only sold in made it.
        /// Left out when the recall applies everywhere.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country: Option<String>,
    },
    Correction {
        subject: String,
        field: String,
        old_value: String,
        new_value: String,
        reason: String,
    },

    // Items
    /// One action applied to one or more items, signed once. At most
    /// [`MAX_ITEMS_PER_ENTRY`] items; larger shipments span several entries.
    Items {
        items: Vec<PublicId>,
        actor: Actor,
        action: ItemAction,
    },
    /// Replace a damaged label. The new item joins the old item's batch,
    /// takes over its state, and the old public ID becomes Voided.
    LabelReissued {
        old_item: PublicId,
        new_item: PublicId,
        /// Base64 Argon2id commitment to the new item's secret code.
        commitment: String,
    },

    // Scans
    ScanRecorded {
        item: PublicId,
        /// ISO 3166-1 country code, from the network edge.
        country: Option<String>,
        /// Coarse region, such as a Nigerian state code, when known.
        region: Option<String>,
        verdict: Verdict,
    },

    // Testing the contents
    /// A testing laboratory joins, approved by the registry admin like a
    /// manufacturer. Only approved labs can sign sample results.
    LabApproved {
        org: OrgId,
        legal_name: String,
        /// Accreditation the admin checked, such as an ISO/IEC 17025 number.
        accreditation: Option<String>,
    },
    /// An item bought from a shop to be tested. Signed by the item's
    /// manufacturer or by the lab itself, before the result is known.
    SampleTaken {
        sample: String,
        item: PublicId,
        /// The shop that held the item, from its custody record.
        bought_from: Option<OrgId>,
        lab: OrgId,
    },
    /// The lab's finding on a sample, signed by that lab and nobody else.
    SampleResult {
        sample: String,
        item: PublicId,
        outcome: SampleOutcome,
        /// SHA-256 (hex) of the lab's full report, which is kept off the log.
        report_sha256: Option<String>,
    },
    /// A certificate of analysis for a batch, published by its manufacturer.
    /// The log fixes the document and who issued it; it does not vouch for
    /// the lab, which may not be on Batach.
    BatchCertificate {
        batch: BatchId,
        /// SHA-256 (hex) of the certificate document.
        document_sha256: String,
        issued_by: String,
        /// YYYY-MM-DD.
        issued_on: String,
    },
    /// The registry admin checked a brand owner's letter authorising an
    /// importer to bring in and label the brand's products. The letter is
    /// kept off the log; its hash, the brand and the term are fixed here.
    BrandAuthorised {
        org: OrgId,
        brand: String,
        /// The brand owner, as named on the letter.
        granted_by: String,
        /// SHA-256 (hex) of the letter.
        document_sha256: String,
        /// YYYY-MM-DD, the last day the authorisation covers.
        valid_until: String,
    },
    /// The registry admin withdrew an importer's authorisation for a brand
    /// before it ran out, for example when the brand owner ended it.
    BrandAuthorisationRevoked {
        org: OrgId,
        brand: String,
        reason: String,
    },

    // Regulators
    /// The registry admin approved a national regulator, such as a food and
    /// drug agency. With its own key it can then confirm registrations and
    /// recall batches. Batach limits it to manufacturers registered in
    /// `country`; the log names the regulator on everything it signs, so an
    /// act outside its remit is visible to anyone.
    RegulatorApproved {
        org: OrgId,
        legal_name: String,
        /// ISO 3166-1 code of the country it regulates.
        country: String,
    },
    /// A regulator confirmed that a manufacturer is registered with it, or,
    /// with `product`, that one of its products is, under `number`.
    RegistrationConfirmed {
        regulator: OrgId,
        manufacturer: OrgId,
        product: Option<ProductId>,
        number: String,
        /// YYYY-MM-DD, the last day the registration covers, when it lapses.
        valid_until: Option<String>,
    },
    /// A regulator withdrew a registration it had confirmed.
    RegistrationWithdrawn {
        regulator: OrgId,
        manufacturer: OrgId,
        product: Option<ProductId>,
        reason: String,
    },
}

impl EntryBody {
    /// The serialised `type` tag, such as `batch_created`.
    pub fn kind(&self) -> &'static str {
        match self {
            EntryBody::ManufacturerApproved { .. } => "manufacturer_approved",
            EntryBody::AdminKeysRotated { .. } => "admin_keys_rotated",
            EntryBody::OrgKeyAdded { .. } => "org_key_added",
            EntryBody::OrgKeyRevoked { .. } => "org_key_revoked",
            EntryBody::RetailerInvited { .. } => "retailer_invited",
            EntryBody::RetailerAccepted { .. } => "retailer_accepted",
            EntryBody::ProductCreated { .. } => "product_created",
            EntryBody::ProductUpdated { .. } => "product_updated",
            EntryBody::BatchCreated { .. } => "batch_created",
            EntryBody::BatchActivated { .. } => "batch_activated",
            EntryBody::BatchSplit { .. } => "batch_split",
            EntryBody::BatchRecalled { .. } => "batch_recalled",
            EntryBody::Correction { .. } => "correction",
            EntryBody::Items { .. } => "items",
            EntryBody::LabelReissued { .. } => "label_reissued",
            EntryBody::ScanRecorded { .. } => "scan_recorded",
            EntryBody::LabApproved { .. } => "lab_approved",
            EntryBody::SampleTaken { .. } => "sample_taken",
            EntryBody::SampleResult { .. } => "sample_result",
            EntryBody::BatchCertificate { .. } => "batch_certificate",
            EntryBody::BrandAuthorised { .. } => "brand_authorised",
            EntryBody::BrandAuthorisationRevoked { .. } => "brand_authorisation_revoked",
            EntryBody::RegulatorApproved { .. } => "regulator_approved",
            EntryBody::RegistrationConfirmed { .. } => "registration_confirmed",
            EntryBody::RegistrationWithdrawn { .. } => "registration_withdrawn",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub v: u8,
    pub at_ms: UnixMillis,
    pub signer: EntrySigner,
    pub key_id: String,
    pub body: EntryBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEntry {
    pub entry: Entry,
    /// Ed25519 signature, base64.
    pub sig: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EntryError {
    #[error("entry could not be encoded: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("signature is not valid base64 or has the wrong length")]
    MalformedSignature,
    #[error("signature does not verify")]
    BadSignature,
    #[error("entry key id {entry} does not match verifying key {key}")]
    KeyMismatch { entry: String, key: String },
}

/// Short, stable identifier for a public key: hex of the first eight bytes
/// of its SHA-256.
pub fn key_id(key: &VerifyingKey) -> String {
    let digest = Sha256::digest(key.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

impl Entry {
    pub fn new(
        at_ms: UnixMillis,
        signer: EntrySigner,
        key: &VerifyingKey,
        body: EntryBody,
    ) -> Self {
        Self {
            v: ENTRY_VERSION,
            at_ms,
            signer,
            key_id: key_id(key),
            body,
        }
    }

    /// The exact bytes covered by the signature: the context string
    /// followed by the SHA-256 of the entry's JSON. Signing a fixed-size
    /// digest keeps the message within AWS KMS's 4 KiB limit for raw
    /// Ed25519 signing, however many items the entry covers.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, EntryError> {
        let mut out = SIGNING_CONTEXT.to_vec();
        out.extend_from_slice(&Sha256::digest(serde_json::to_vec(self)?));
        Ok(out)
    }

    pub fn sign(self, key: &SigningKey) -> Result<SignedEntry, EntryError> {
        let sig = key.sign(&self.signing_bytes()?);
        Ok(SignedEntry {
            entry: self,
            sig: B64.encode(sig.to_bytes()),
        })
    }
}

impl SignedEntry {
    /// Attach a signature produced elsewhere, for example by a KMS or by a
    /// manufacturer's own signing agent.
    pub fn from_parts(entry: Entry, signature: &[u8; 64]) -> Self {
        Self {
            entry,
            sig: B64.encode(signature),
        }
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<(), EntryError> {
        let expected = key_id(key);
        if self.entry.key_id != expected {
            return Err(EntryError::KeyMismatch {
                entry: self.entry.key_id.clone(),
                key: expected,
            });
        }
        let raw = B64
            .decode(&self.sig)
            .map_err(|_| EntryError::MalformedSignature)?;
        let bytes: [u8; 64] = raw.try_into().map_err(|_| EntryError::MalformedSignature)?;
        key.verify(&self.entry.signing_bytes()?, &Signature::from_bytes(&bytes))
            .map_err(|_| EntryError::BadSignature)
    }

    /// The bytes stored as a leaf of the transparency log.
    pub fn leaf_bytes(&self) -> Result<Vec<u8>, EntryError> {
        Ok(serde_json::to_vec(self)?)
    }
}

/// One line of a batch item list: the data committed to by `items_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemLeaf {
    pub public_id: PublicId,
    /// Base64 Argon2id commitment to the item's secret code.
    pub commitment: String,
}

impl ItemLeaf {
    pub fn leaf_bytes(&self) -> Result<Vec<u8>, EntryError> {
        Ok(serde_json::to_vec(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn sample(key: &SigningKey) -> Entry {
        Entry::new(
            1_700_000_000_000,
            EntrySigner::Org { org: "acme".into() },
            &key.verifying_key(),
            EntryBody::BatchActivated { batch: "B1".into() },
        )
    }

    #[test]
    fn signed_entry_verifies_with_its_key() {
        let key = SigningKey::generate(&mut OsRng);
        let signed = sample(&key).sign(&key).expect("sign");
        signed.verify(&key.verifying_key()).expect("verify");
    }

    #[test]
    fn tampered_entry_fails() {
        let key = SigningKey::generate(&mut OsRng);
        let mut signed = sample(&key).sign(&key).expect("sign");
        signed.entry.body = EntryBody::BatchActivated { batch: "B2".into() };
        assert!(matches!(
            signed.verify(&key.verifying_key()),
            Err(EntryError::BadSignature)
        ));
    }

    #[test]
    fn other_key_is_rejected() {
        let key = SigningKey::generate(&mut OsRng);
        let other = SigningKey::generate(&mut OsRng);
        let signed = sample(&key).sign(&key).expect("sign");
        assert!(matches!(
            signed.verify(&other.verifying_key()),
            Err(EntryError::KeyMismatch { .. })
        ));
    }

    #[test]
    fn encoding_round_trips() {
        let key = SigningKey::generate(&mut OsRng);
        let signed = sample(&key).sign(&key).expect("sign");
        let bytes = signed.leaf_bytes().expect("encode");
        let back: SignedEntry = serde_json::from_slice(&bytes).expect("decode");
        assert_eq!(back, signed);
        back.verify(&key.verifying_key())
            .expect("verify after round trip");
    }
}
