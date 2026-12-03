//! Replays the Batach log from the start and reports every problem it finds.
//!
//! The replayer trusts only the keys it is given at the start: the registry
//! admin key set and the Batach service key. Every other key must be added
//! through the log by someone entitled to add it. A monitor run by a
//! manufacturer additionally watches for entries signed in its own name.

pub mod sync;

use std::collections::{HashMap, HashSet};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use batach_core::entry::{
    Carrier, EntryBody, EntrySigner, ItemLeaf, MAX_ITEMS_PER_ENTRY, SignedEntry, key_id,
};

/// A shelf sample: the item, the lab testing it, and whether it has a result.
struct Sample {
    item: PublicId,
    lab: OrgId,
    resulted: bool,
}
use batach_core::state::{Actor, ItemContext, ItemState, apply, can_reissue};
use batach_core::{BatchId, OrgId, ProductId, PublicId};
use batach_log::MemoryTree;
use ed25519_dalek::VerifyingKey;

/// A problem found while replaying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Position of the entry in the log.
    pub index: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyOwner {
    Admin,
    Service,
    Org(OrgId),
}

struct KeyRecord {
    owner: KeyOwner,
    key: VerifyingKey,
    revoked: bool,
}

struct Batch {
    manufacturer: OrgId,
    #[allow(dead_code)]
    carrier: Carrier,
    quantity_cap: u32,
    items_root: String,
    activated: bool,
    recalled: bool,
    items_registered: bool,
    /// False for a label run, which gets its dates when it is split into lots.
    dated: bool,
    /// Items in published order, so item number `n` is `items[n - 1]`.
    items: Vec<PublicId>,
}

/// Item list published beside the log for each batch.
pub struct BatchItems {
    pub batch: BatchId,
    pub items: Vec<ItemLeaf>,
}

#[derive(Default)]
pub struct Replayer {
    keys: HashMap<String, KeyRecord>,
    manufacturers: HashSet<OrgId>,
    labs: HashSet<OrgId>,
    regulators: HashSet<OrgId>,
    samples: HashMap<String, Sample>,
    /// (manufacturer, retailer) pairs.
    invitations: HashSet<(OrgId, OrgId)>,
    relationships: HashSet<(OrgId, OrgId)>,
    products: HashMap<ProductId, OrgId>,
    batches: HashMap<BatchId, Batch>,
    item_batch: HashMap<PublicId, BatchId>,
    items: HashMap<PublicId, ItemState>,
    pending_items: HashMap<BatchId, Vec<ItemLeaf>>,
    next_index: u64,
    findings: Vec<Finding>,
}

impl Replayer {
    /// Start a replay that trusts the given admin keys and service key.
    pub fn new(admin_keys: &[VerifyingKey], service_key: &VerifyingKey) -> Self {
        let mut r = Self::default();
        for k in admin_keys {
            r.add_key(KeyOwner::Admin, *k);
        }
        r.add_key(KeyOwner::Service, *service_key);
        r
    }

    fn add_key(&mut self, owner: KeyOwner, key: VerifyingKey) {
        self.keys.insert(
            key_id(&key),
            KeyRecord {
                owner,
                key,
                revoked: false,
            },
        );
    }

    /// Provide a batch's published item list. May be given before or after
    /// the BatchCreated entry; it is checked against the committed root.
    pub fn add_batch_items(&mut self, batch_items: BatchItems) {
        self.pending_items
            .insert(batch_items.batch, batch_items.items);
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn item_state(&self, item: &str) -> Option<&ItemState> {
        self.items.get(item)
    }

    fn flag(&mut self, index: u64, message: impl Into<String>) {
        self.findings.push(Finding {
            index,
            message: message.into(),
        });
    }

    /// Replay one entry. Problems are recorded as findings; replay continues.
    pub fn push(&mut self, signed: &SignedEntry) {
        let index = self.next_index;
        self.next_index += 1;
        if let Err(msg) = self.check(signed) {
            self.flag(index, msg);
        }
    }

    fn check(&mut self, signed: &SignedEntry) -> Result<(), String> {
        let e = &signed.entry;

        // 1. The signing key must be known, unrevoked, belong to the claimed
        //    signer, and produce a valid signature.
        let rec = self
            .keys
            .get(&e.key_id)
            .ok_or_else(|| format!("unknown key {}", e.key_id))?;
        if rec.revoked {
            return Err(format!("key {} was revoked before this entry", e.key_id));
        }
        let owner_ok = match (&e.signer, &rec.owner) {
            (EntrySigner::Admin, KeyOwner::Admin) | (EntrySigner::Service, KeyOwner::Service) => {
                true
            }
            (EntrySigner::Org { org }, KeyOwner::Org(o)) => org == o,
            _ => false,
        };
        if !owner_ok {
            return Err(format!(
                "key {} does not belong to signer {:?}",
                e.key_id, e.signer
            ));
        }
        signed
            .verify(&rec.key)
            .map_err(|err| format!("signature: {err}"))?;

        let signer_org = match &e.signer {
            EntrySigner::Org { org } => Some(org.clone()),
            _ => None,
        };
        let is_admin = matches!(e.signer, EntrySigner::Admin);
        let is_service = matches!(e.signer, EntrySigner::Service);
        let signed_by = |org: &str| signer_org.as_deref() == Some(org);

        // 2. The entry must be one this signer is entitled to make.
        match &e.body {
            EntryBody::ManufacturerApproved { org, .. } => {
                if !is_admin {
                    return Err("only the registry admin can approve a manufacturer".into());
                }
                if self.labs.contains(org) || self.regulators.contains(org) {
                    return Err(format!("{org} is already a lab or regulator"));
                }
                self.manufacturers.insert(org.clone());
            }
            EntryBody::AdminKeysRotated { keys, threshold } => {
                if !is_admin {
                    return Err("only the registry admin can rotate admin keys".into());
                }
                if *threshold != 1 {
                    // Multi-signature entries are not yet in the format.
                    return Err(
                        "admin thresholds above 1 are not yet supported by the entry format".into(),
                    );
                }
                let new: Vec<VerifyingKey> = keys
                    .iter()
                    .map(|k| decode_key(k))
                    .collect::<Result<_, _>>()?;
                for r in self
                    .keys
                    .values_mut()
                    .filter(|r| r.owner == KeyOwner::Admin)
                {
                    r.revoked = true;
                }
                for k in new {
                    self.add_key(KeyOwner::Admin, k);
                }
            }
            EntryBody::OrgKeyAdded {
                org,
                key_id: claimed,
                public_key,
            } => {
                let is_known_retailer = self.invitations.iter().any(|(_, r)| r == org);
                let entitled = is_admin
                    || signed_by(org)
                    || (is_service && is_known_retailer && !self.manufacturers.contains(org));
                if !entitled {
                    return Err(format!("not entitled to add a key for {org}"));
                }
                let key = decode_key(public_key)?;
                if &key_id(&key) != claimed {
                    return Err("key id does not match the public key".into());
                }
                if self.keys.contains_key(claimed) {
                    return Err(format!("key {claimed} is already registered"));
                }
                self.add_key(KeyOwner::Org(org.clone()), key);
            }
            EntryBody::OrgKeyRevoked {
                org,
                key_id: target,
            } => {
                if !(is_admin || signed_by(org)) {
                    return Err(format!("not entitled to revoke a key of {org}"));
                }
                match self.keys.get_mut(target) {
                    Some(r) if r.owner == KeyOwner::Org(org.clone()) => r.revoked = true,
                    _ => return Err(format!("{org} has no key {target}")),
                }
            }
            EntryBody::RetailerInvited {
                manufacturer,
                retailer,
            } => {
                if !signed_by(manufacturer) || !self.manufacturers.contains(manufacturer) {
                    return Err("only an approved manufacturer can invite its retailers".into());
                }
                self.invitations
                    .insert((manufacturer.clone(), retailer.clone()));
            }
            EntryBody::RetailerAccepted {
                manufacturer,
                retailer,
            } => {
                if !signed_by(retailer) {
                    return Err("only the retailer can accept its invitation".into());
                }
                if !self
                    .invitations
                    .contains(&(manufacturer.clone(), retailer.clone()))
                {
                    return Err("accepted an invitation that was never made".into());
                }
                self.relationships
                    .insert((manufacturer.clone(), retailer.clone()));
            }
            EntryBody::ProductCreated { product, .. } => {
                let org = signer_org
                    .clone()
                    .filter(|o| self.manufacturers.contains(o));
                let org = org.ok_or("only an approved manufacturer can create products")?;
                if self.products.contains_key(product) {
                    return Err(format!("product {product} already exists"));
                }
                self.products.insert(product.clone(), org);
            }
            EntryBody::ProductUpdated { product, .. } => {
                if !self.products.get(product).is_some_and(|o| signed_by(o)) {
                    return Err("only the product's manufacturer can update it".into());
                }
            }
            EntryBody::BatchCreated {
                batch,
                product,
                carrier,
                quantity_cap,
                items_root,
                manufactured_on,
                ..
            } => {
                let owner = self
                    .products
                    .get(product)
                    .ok_or("batch for an unknown product")?
                    .clone();
                if !signed_by(&owner) {
                    return Err("only the product's manufacturer can create batches".into());
                }
                if self.batches.contains_key(batch) {
                    return Err(format!("batch {batch} already exists"));
                }
                self.batches.insert(
                    batch.clone(),
                    Batch {
                        manufacturer: owner,
                        carrier: *carrier,
                        quantity_cap: *quantity_cap,
                        items_root: items_root.clone(),
                        activated: false,
                        recalled: false,
                        items_registered: false,
                        dated: manufactured_on.is_some(),
                        items: Vec::new(),
                    },
                );
                self.register_items(batch)?;
            }
            EntryBody::BatchActivated { batch } => {
                let b = self.batches.get_mut(batch).ok_or("unknown batch")?;
                if !signed_by(&b.manufacturer) {
                    return Err("only the batch's manufacturer can activate it".into());
                }
                if !b.dated {
                    return Err(
                        "a label run has no dates; give its labels a lot before activating".into(),
                    );
                }
                b.activated = true;
                for (item, b_id) in &self.item_batch {
                    if b_id == batch
                        && let Some(s @ ItemState::Created) = self.items.get_mut(item)
                    {
                        *s = ItemState::Activated;
                    }
                }
            }
            EntryBody::BatchSplit {
                batch,
                new_batch,
                from_seq,
                to_seq,
                ..
            } => {
                let run = self.batches.get(batch).ok_or("split of an unknown batch")?;
                if !signed_by(&run.manufacturer) {
                    return Err("only the batch's manufacturer can split it".into());
                }
                if run.dated || run.activated || run.recalled {
                    return Err("only an undated, unactivated label run can be split".into());
                }
                if self.batches.contains_key(new_batch) {
                    return Err(format!("batch {new_batch} already exists"));
                }
                let (from, to) = (*from_seq as usize, *to_seq as usize);
                if from == 0 || from > to || to > run.items.len() {
                    return Err(format!(
                        "items {from_seq} to {to_seq} are not in a run of {}",
                        run.items.len()
                    ));
                }
                let moved = run.items[from - 1..to].to_vec();
                if let Some(taken) = moved
                    .iter()
                    .find(|i| self.item_batch.get(*i).map(String::as_str) != Some(batch))
                {
                    return Err(format!("item {taken} has already been given a lot"));
                }
                let child = Batch {
                    manufacturer: run.manufacturer.clone(),
                    carrier: run.carrier,
                    quantity_cap: (to - from + 1) as u32,
                    items_root: String::new(),
                    activated: false,
                    recalled: false,
                    items_registered: true,
                    dated: true,
                    items: moved,
                };
                for item in &child.items {
                    self.item_batch.insert(item.clone(), new_batch.clone());
                }
                self.batches.insert(new_batch.clone(), child);
            }
            EntryBody::BatchRecalled { batch, country, .. } => {
                let b = self.batches.get_mut(batch).ok_or("unknown batch")?;
                let by_regulator = signer_org
                    .as_ref()
                    .is_some_and(|o| self.regulators.contains(o));
                if country.is_some() {
                    // In one country: the batch itself stays as it is.
                    if !by_regulator {
                        return Err("only a regulator can recall a batch in one country".into());
                    }
                } else {
                    if !(signed_by(&b.manufacturer) || by_regulator) {
                        return Err(
                            "only the batch's manufacturer or a regulator can recall it".into()
                        );
                    }
                    b.recalled = true;
                }
            }
            EntryBody::Correction { subject, .. } => {
                // A correction to a batch or product must come from its owner
                // or the admin; other subjects need an organisation or admin.
                let owner = self
                    .batches
                    .get(subject)
                    .map(|b| b.manufacturer.clone())
                    .or_else(|| self.products.get(subject).cloned());
                let entitled = match owner {
                    Some(o) => is_admin || signed_by(&o),
                    None => is_admin || signer_org.is_some(),
                };
                if !entitled {
                    return Err(format!("not entitled to correct {subject}"));
                }
            }
            EntryBody::Items {
                items,
                actor,
                action,
            } => {
                if items.is_empty() || items.len() > MAX_ITEMS_PER_ENTRY {
                    return Err(format!(
                        "an entry must cover between 1 and {MAX_ITEMS_PER_ENTRY} items"
                    ));
                }
                let actor_ok = match actor {
                    Actor::Manufacturer { org } | Actor::Retailer { org } => signed_by(org),
                    Actor::Consumer { .. } => is_service,
                };
                if !actor_ok {
                    return Err("entry signer does not match the acting party".into());
                }
                // All-or-nothing: compute every new state before applying any.
                let mut next_states = Vec::with_capacity(items.len());
                let mut seen = HashSet::new();
                for item in items {
                    if !seen.insert(item) {
                        return Err(format!("item {item} appears twice in one entry"));
                    }
                    let batch_id = self
                        .item_batch
                        .get(item)
                        .ok_or_else(|| format!("unknown item {item}"))?;
                    let manufacturer = self.batches[batch_id].manufacturer.clone();
                    let state = self.items.get(item).cloned().unwrap_or(ItemState::Created);
                    let rels = &self.relationships;
                    let is_retailer =
                        |r: &str| rels.contains(&(manufacturer.clone(), r.to_string()));
                    let ctx = ItemContext {
                        manufacturer: &manufacturer,
                        is_retailer: &is_retailer,
                    };
                    let next = apply(&state, action, actor, &ctx, e.at_ms)
                        .map_err(|err| format!("rule on {item}: {err}"))?;
                    next_states.push((item.clone(), next));
                }
                self.items.extend(next_states);
            }
            EntryBody::LabelReissued {
                old_item, new_item, ..
            } => {
                let batch_id = self
                    .item_batch
                    .get(old_item)
                    .ok_or_else(|| format!("unknown item {old_item}"))?
                    .clone();
                if !signed_by(&self.batches[&batch_id].manufacturer) {
                    return Err("only the manufacturer can reissue a label".into());
                }
                if self.item_batch.contains_key(new_item) {
                    return Err(format!("item {new_item} already exists"));
                }
                let state = self
                    .items
                    .get(old_item)
                    .cloned()
                    .unwrap_or(ItemState::Created);
                if !can_reissue(&state) {
                    return Err(format!(
                        "cannot reissue a label on an item that is {}",
                        state.name()
                    ));
                }
                self.item_batch.insert(new_item.clone(), batch_id);
                self.items.insert(new_item.clone(), state);
                self.items.insert(
                    old_item.clone(),
                    ItemState::Voided {
                        replaced_by: new_item.clone(),
                    },
                );
            }
            EntryBody::ScanRecorded { item, .. } => {
                if !is_service {
                    return Err("scans are recorded by the Batach service key".into());
                }
                if !self.item_batch.contains_key(item) {
                    return Err(format!("scan of unknown item {item}"));
                }
            }
            EntryBody::LabApproved { org, .. } => {
                if !is_admin {
                    return Err("only the registry admin can approve a lab".into());
                }
                if self.manufacturers.contains(org) || self.regulators.contains(org) {
                    return Err(format!("{org} is already a manufacturer or regulator"));
                }
                self.labs.insert(org.clone());
            }
            EntryBody::SampleTaken {
                sample, item, lab, ..
            } => {
                let batch_id = self
                    .item_batch
                    .get(item)
                    .ok_or_else(|| format!("sample of unknown item {item}"))?;
                let manufacturer = &self.batches[batch_id].manufacturer;
                if !self.labs.contains(lab) {
                    return Err(format!("{lab} is not an approved lab"));
                }
                if !(signed_by(manufacturer) || signed_by(lab)) {
                    return Err(
                        "only the item's manufacturer or the testing lab can record a sample"
                            .into(),
                    );
                }
                if self.samples.contains_key(sample) {
                    return Err(format!("sample {sample} already exists"));
                }
                self.samples.insert(
                    sample.clone(),
                    Sample {
                        item: item.clone(),
                        lab: lab.clone(),
                        resulted: false,
                    },
                );
            }
            EntryBody::SampleResult { sample, item, .. } => {
                let s = self
                    .samples
                    .get_mut(sample)
                    .ok_or_else(|| format!("result for unknown sample {sample}"))?;
                if &s.item != item {
                    return Err(format!("sample {sample} is of {}, not {item}", s.item));
                }
                if signer_org.as_deref() != Some(s.lab.as_str()) {
                    return Err("only the lab named on the sample can record its result".into());
                }
                if s.resulted {
                    return Err(format!("sample {sample} already has a result"));
                }
                s.resulted = true;
            }
            EntryBody::BatchCertificate { batch, .. } => {
                let b = self
                    .batches
                    .get(batch)
                    .ok_or("certificate for an unknown batch")?;
                if !signed_by(&b.manufacturer) {
                    return Err("only the batch's manufacturer can publish its certificate".into());
                }
            }
            EntryBody::BrandAuthorised { org, .. } => {
                if !is_admin {
                    return Err("only the registry admin can record a brand authorisation".into());
                }
                if !self.manufacturers.contains(org) {
                    return Err(format!("{org} is not an approved manufacturer or importer"));
                }
            }
            EntryBody::BrandAuthorisationRevoked { org, .. } => {
                if !is_admin {
                    return Err("only the registry admin can revoke a brand authorisation".into());
                }
                if !self.manufacturers.contains(org) {
                    return Err(format!("{org} is not an approved manufacturer or importer"));
                }
            }
            EntryBody::RegulatorApproved { org, .. } => {
                if !is_admin {
                    return Err("only the registry admin can approve a regulator".into());
                }
                if self.manufacturers.contains(org) || self.labs.contains(org) {
                    return Err(format!("{org} is already a manufacturer or lab"));
                }
                self.regulators.insert(org.clone());
            }
            EntryBody::RegistrationConfirmed {
                regulator,
                manufacturer,
                product,
                ..
            }
            | EntryBody::RegistrationWithdrawn {
                regulator,
                manufacturer,
                product,
                ..
            } => {
                if !signed_by(regulator) || !self.regulators.contains(regulator) {
                    return Err("only an approved regulator can sign its own registrations".into());
                }
                if !self.manufacturers.contains(manufacturer) {
                    return Err(format!("{manufacturer} is not an approved manufacturer"));
                }
                if let Some(p) = product
                    && self.products.get(p) != Some(manufacturer)
                {
                    return Err(format!("product {p} is not made by {manufacturer}"));
                }
            }
        }
        Ok(())
    }

    fn register_items(&mut self, batch: &str) -> Result<(), String> {
        let Some(items) = self.pending_items.remove(batch) else {
            return Err(format!("item list for batch {batch} was not provided"));
        };
        let b = self.batches.get_mut(batch).ok_or("unknown batch")?;
        if items.len() as u64 > u64::from(b.quantity_cap) {
            return Err(format!(
                "batch {batch} lists {} items but its cap is {}",
                items.len(),
                b.quantity_cap
            ));
        }
        let root = items_root(&items).map_err(|e| e.to_string())?;
        if root != b.items_root {
            return Err(format!(
                "item list for batch {batch} does not match its committed root"
            ));
        }
        b.items_registered = true;
        b.items = items.iter().map(|l| l.public_id.clone()).collect();
        for leaf in items {
            if self
                .item_batch
                .insert(leaf.public_id.clone(), batch.to_string())
                .is_some()
            {
                return Err(format!(
                    "item {} appears in more than one batch",
                    leaf.public_id
                ));
            }
            self.items.insert(leaf.public_id, ItemState::Created);
        }
        Ok(())
    }
}

/// Merkle root (base64) over a batch item list, as committed in BatchCreated.
pub fn items_root(items: &[ItemLeaf]) -> Result<String, batach_core::entry::EntryError> {
    let mut tree = MemoryTree::new();
    for leaf in items {
        tree.append(&leaf.leaf_bytes()?);
    }
    Ok(B64.encode(tree.root()))
}

fn decode_key(b64: &str) -> Result<VerifyingKey, String> {
    let raw = B64.decode(b64).map_err(|_| "public key is not base64")?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "public key has the wrong length")?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "public key is invalid".to_string())
}
