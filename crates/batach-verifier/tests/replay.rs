//! End-to-end replay: an honest history replays cleanly, and each kind of
//! cheating is caught.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use batach_core::commitment::{CommitmentParams, commit_b64};
use batach_core::entry::{
    Carrier, Entry, EntryBody, EntrySigner, ItemLeaf, SampleOutcome, SignedEntry, key_id,
};
use batach_core::state::{Actor, ItemAction, ItemState};
use batach_verifier::{BatchItems, Replayer, items_root};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

struct World {
    admin: SigningKey,
    service: SigningKey,
    acme: SigningKey,
    shop: SigningKey,
    items: Vec<ItemLeaf>,
    t: i64,
}

impl World {
    fn new() -> Self {
        let p = CommitmentParams::INSECURE_TEST;
        let items = (0..3)
            .map(|i| {
                let id = format!("ITEM{i:012}");
                ItemLeaf {
                    commitment: commit_b64(&id, "SECRETSECRET", p).expect("commit"),
                    public_id: id,
                }
            })
            .collect();
        Self {
            admin: SigningKey::generate(&mut OsRng),
            service: SigningKey::generate(&mut OsRng),
            acme: SigningKey::generate(&mut OsRng),
            shop: SigningKey::generate(&mut OsRng),
            items,
            t: 1_700_000_000_000,
        }
    }

    fn sign(&mut self, signer: EntrySigner, key: &SigningKey, body: EntryBody) -> SignedEntry {
        self.t += 1000;
        Entry::new(self.t, signer, &key.verifying_key(), body)
            .sign(key)
            .expect("sign")
    }

    fn org(name: &str) -> EntrySigner {
        EntrySigner::Org { org: name.into() }
    }

    fn item(&mut self, i: usize, actor: Actor, action: ItemAction) -> SignedEntry {
        let (signer, key) = match &actor {
            Actor::Manufacturer { .. } => (Self::org("acme"), self.acme.clone()),
            Actor::Retailer { .. } => (Self::org("shop"), self.shop.clone()),
            Actor::Consumer { .. } => (EntrySigner::Service, self.service.clone()),
        };
        let item = self.items[i].public_id.clone();
        self.sign(
            signer,
            &key,
            EntryBody::Items {
                items: vec![item],
                actor,
                action,
            },
        )
    }

    fn honest_history(&mut self) -> Vec<SignedEntry> {
        let admin = self.admin.clone();
        let acme = self.acme.clone();
        let shop = self.shop.clone();
        let service = self.service.clone();
        let mfr = Actor::Manufacturer { org: "acme".into() };
        let retailer = Actor::Retailer { org: "shop".into() };
        let root = items_root(&self.items).expect("root");
        vec![
            self.sign(
                EntrySigner::Admin,
                &admin,
                EntryBody::ManufacturerApproved {
                    org: "acme".into(),
                    legal_name: "Acme Lubricants Ltd".into(),
                    cac_number: Some("RC123456".into()),
                },
            ),
            self.sign(
                EntrySigner::Admin,
                &admin,
                EntryBody::OrgKeyAdded {
                    org: "acme".into(),
                    key_id: key_id(&acme.verifying_key()),
                    public_key: B64.encode(acme.verifying_key().as_bytes()),
                },
            ),
            self.sign(
                Self::org("acme"),
                &acme,
                EntryBody::RetailerInvited {
                    manufacturer: "acme".into(),
                    retailer: "shop".into(),
                },
            ),
            self.sign(
                EntrySigner::Service,
                &service,
                EntryBody::OrgKeyAdded {
                    org: "shop".into(),
                    key_id: key_id(&shop.verifying_key()),
                    public_key: B64.encode(shop.verifying_key().as_bytes()),
                },
            ),
            self.sign(
                Self::org("shop"),
                &shop,
                EntryBody::RetailerAccepted {
                    manufacturer: "acme".into(),
                    retailer: "shop".into(),
                },
            ),
            self.sign(
                Self::org("acme"),
                &acme,
                EntryBody::ProductCreated {
                    product: "oil-5l".into(),
                    content_hash: "h".into(),
                },
            ),
            self.sign(
                Self::org("acme"),
                &acme,
                EntryBody::BatchCreated {
                    batch: "B1".into(),
                    product: "oil-5l".into(),
                    manufactured_on: Some("2026-10-01".into()),
                    expires_on: Some("2029-10-01".into()),
                    carrier: Carrier::ScratchOff,
                    quantity_cap: 3,
                    items_root: root,
                    commitment_params: CommitmentParams::INSECURE_TEST,
                },
            ),
            self.sign(
                Self::org("acme"),
                &acme,
                EntryBody::BatchActivated { batch: "B1".into() },
            ),
            self.item(0, mfr.clone(), ItemAction::Ship { to: "shop".into() }),
            self.item(0, retailer.clone(), ItemAction::Receive),
            self.item(0, retailer, ItemAction::Sell),
            self.item(
                0,
                Actor::Consumer {
                    account: "c1".into(),
                },
                ItemAction::Consume,
            ),
        ]
    }

    fn replayer(&self) -> Replayer {
        let mut r = Replayer::new(&[self.admin.verifying_key()], &self.service.verifying_key());
        r.add_batch_items(BatchItems {
            batch: "B1".into(),
            items: self.items.clone(),
        });
        r
    }
}

fn replay(w: &World, entries: &[SignedEntry]) -> Replayer {
    let mut r = w.replayer();
    for e in entries {
        r.push(e);
    }
    r
}

#[test]
fn honest_history_has_no_findings() {
    let mut w = World::new();
    let log = w.honest_history();
    let r = replay(&w, &log);
    assert!(r.findings().is_empty(), "{:?}", r.findings());
    assert_eq!(
        r.item_state(&w.items[0].public_id).map(ItemState::name),
        Some("consumed")
    );
    assert_eq!(
        r.item_state(&w.items[1].public_id).map(ItemState::name),
        Some("activated")
    );
}

#[test]
fn tampered_entry_is_caught() {
    let mut w = World::new();
    let mut log = w.honest_history();
    // Someone edits the legal name after signing.
    if let EntryBody::ManufacturerApproved { legal_name, .. } = &mut log[0].entry.body {
        *legal_name = "Fake Oil Ltd".into();
    }
    let r = replay(&w, &log);
    assert_eq!(r.findings()[0].index, 0);
    assert!(r.findings()[0].message.contains("signature"));
}

#[test]
fn retailer_cannot_receive_an_item_never_shipped_to_it() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let rogue = w.item(
        1,
        Actor::Retailer { org: "shop".into() },
        ItemAction::Receive,
    );
    log.push(rogue);
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1);
    assert!(
        r.findings()[0].message.starts_with("rule on "),
        "{:?}",
        r.findings()
    );
}

#[test]
fn unapproved_organisation_cannot_create_products() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let shop = w.shop.clone();
    log.push(w.sign(
        World::org("shop"),
        &shop,
        EntryBody::ProductCreated {
            product: "fake".into(),
            content_hash: "h".into(),
        },
    ));
    let r = replay(&w, &log);
    assert!(
        r.findings()
            .iter()
            .any(|f| f.message.contains("approved manufacturer"))
    );
}

#[test]
fn batch_list_larger_than_its_cap_is_caught() {
    let mut w = World::new();
    let mut log = w.honest_history();
    // Rewrite the batch to claim a cap of 2 while publishing 3 items.
    let acme = w.acme.clone();
    let root = items_root(&w.items).expect("root");
    log[6] = w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchCreated {
            batch: "B1".into(),
            product: "oil-5l".into(),
            manufactured_on: Some("2026-10-01".into()),
            expires_on: None,
            carrier: Carrier::ScratchOff,
            quantity_cap: 2,
            items_root: root,
            commitment_params: CommitmentParams::INSECURE_TEST,
        },
    );
    let r = replay(&w, &log);
    assert!(
        r.findings().iter().any(|f| f.message.contains("cap")),
        "{:?}",
        r.findings()
    );
}

#[test]
fn revoked_key_cannot_sign_later_entries() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let admin = w.admin.clone();
    let acme = w.acme.clone();
    log.push(w.sign(
        EntrySigner::Admin,
        &admin,
        EntryBody::OrgKeyRevoked {
            org: "acme".into(),
            key_id: key_id(&acme.verifying_key()),
        },
    ));
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchRecalled {
            batch: "B1".into(),
            reason: "x".into(),
            country: None,
        },
    ));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1);
    assert!(r.findings()[0].message.contains("revoked"));
}

fn bulk(w: &mut World, idx: &[usize], actor: Actor, action: ItemAction) -> SignedEntry {
    let (signer, key) = match &actor {
        Actor::Manufacturer { .. } => (World::org("acme"), w.acme.clone()),
        Actor::Retailer { .. } => (World::org("shop"), w.shop.clone()),
        Actor::Consumer { .. } => (EntrySigner::Service, w.service.clone()),
    };
    let items = idx.iter().map(|i| w.items[*i].public_id.clone()).collect();
    w.sign(
        signer,
        &key,
        EntryBody::Items {
            items,
            actor,
            action,
        },
    )
}

#[test]
fn bulk_entry_is_all_or_nothing() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let mfr = Actor::Manufacturer { org: "acme".into() };
    let shop = Actor::Retailer { org: "shop".into() };
    log.push(bulk(
        &mut w,
        &[1, 2],
        mfr,
        ItemAction::Ship { to: "shop".into() },
    ));
    log.push(bulk(&mut w, &[1, 2], shop.clone(), ItemAction::Receive));
    // Item 0 is already consumed, so selling 0 and 1 together must fail
    // without changing item 1.
    log.push(bulk(&mut w, &[0, 1], shop.clone(), ItemAction::Sell));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1, "{:?}", r.findings());
    assert_eq!(
        r.item_state(&w.items[1].public_id).map(ItemState::name),
        Some("received")
    );
    // Listing an item twice in one entry is refused.
    let mut log2 = log.clone();
    log2.push(bulk(&mut w, &[1, 1], shop, ItemAction::Sell));
    let r2 = replay(&w, &log2);
    assert!(r2.findings().iter().any(|f| f.message.contains("twice")));
}

#[test]
fn reissued_label_takes_over_state_and_voids_old_id() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let acme = w.acme.clone();
    let old = w.items[1].public_id.clone();
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::LabelReissued {
            old_item: old.clone(),
            new_item: "NEWITEM000000001".into(),
            commitment: "c".into(),
        },
    ));
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::Items {
            items: vec!["NEWITEM000000001".into()],
            actor: Actor::Manufacturer { org: "acme".into() },
            action: ItemAction::Ship { to: "shop".into() },
        },
    ));
    let r = replay(&w, &log);
    assert!(r.findings().is_empty(), "{:?}", r.findings());
    assert_eq!(r.item_state(&old).map(ItemState::name), Some("voided"));
    assert_eq!(
        r.item_state("NEWITEM000000001").map(ItemState::name),
        Some("shipped")
    );
}

/// The honest history plus an approved lab "lab1" with its key, and a sample
/// of item 0 bought from the shop, recorded by the manufacturer.
fn with_lab(w: &mut World, lab: &SigningKey) -> Vec<SignedEntry> {
    let mut log = w.honest_history();
    let admin = w.admin.clone();
    let acme = w.acme.clone();
    log.push(w.sign(
        EntrySigner::Admin,
        &admin,
        EntryBody::LabApproved {
            org: "lab1".into(),
            legal_name: "Lagos Test Labs Ltd".into(),
            accreditation: Some("ISO/IEC 17025 T-0001".into()),
        },
    ));
    log.push(w.sign(
        EntrySigner::Admin,
        &admin,
        EntryBody::OrgKeyAdded {
            org: "lab1".into(),
            key_id: key_id(&lab.verifying_key()),
            public_key: B64.encode(lab.verifying_key().as_bytes()),
        },
    ));
    let item = w.items[0].public_id.clone();
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::SampleTaken {
            sample: "S1".into(),
            item,
            bought_from: Some("shop".into()),
            lab: "lab1".into(),
        },
    ));
    log
}

fn result(w: &mut World, signer: &str, key: &SigningKey, sample: &str, item: usize) -> SignedEntry {
    let item = w.items[item].public_id.clone();
    w.sign(
        World::org(signer),
        key,
        EntryBody::SampleResult {
            sample: sample.into(),
            item,
            outcome: SampleOutcome::Failed,
            report_sha256: Some("ab".repeat(32)),
        },
    )
}

#[test]
fn lab_result_on_a_shelf_sample_replays_cleanly() {
    let mut w = World::new();
    let lab = SigningKey::generate(&mut OsRng);
    let mut log = with_lab(&mut w, &lab);
    log.push(result(&mut w, "lab1", &lab, "S1", 0));
    // The lab can also buy a sample itself.
    let item = w.items[1].public_id.clone();
    log.push(w.sign(
        World::org("lab1"),
        &lab,
        EntryBody::SampleTaken {
            sample: "S2".into(),
            item,
            bought_from: None,
            lab: "lab1".into(),
        },
    ));
    let r = replay(&w, &log);
    assert!(r.findings().is_empty(), "{:?}", r.findings());
}

#[test]
fn only_the_named_lab_can_record_a_result_and_only_once() {
    let mut w = World::new();
    let lab = SigningKey::generate(&mut OsRng);
    let acme = w.acme.clone();
    let mut log = with_lab(&mut w, &lab);
    // The manufacturer cannot pass its own sample.
    log.push(result(&mut w, "acme", &acme, "S1", 0));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1, "{:?}", r.findings());
    assert!(r.findings()[0].message.contains("only the lab named"));

    let mut log = with_lab(&mut w, &lab);
    log.push(result(&mut w, "lab1", &lab, "S1", 0));
    log.push(result(&mut w, "lab1", &lab, "S1", 0));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1, "{:?}", r.findings());
    assert!(r.findings()[0].message.contains("already has a result"));

    // A result naming a different item than the sample is refused.
    let mut log = with_lab(&mut w, &lab);
    log.push(result(&mut w, "lab1", &lab, "S1", 1));
    let r = replay(&w, &log);
    assert!(
        r.findings()[0].message.contains("is of"),
        "{:?}",
        r.findings()
    );
}

#[test]
fn samples_need_an_approved_lab_and_an_entitled_signer() {
    let mut w = World::new();
    let lab = SigningKey::generate(&mut OsRng);
    let shop = w.shop.clone();
    let acme = w.acme.clone();
    let mut log = with_lab(&mut w, &lab);
    let item = w.items[1].public_id.clone();
    // A shop cannot record a sample of stock it sells.
    log.push(w.sign(
        World::org("shop"),
        &shop,
        EntryBody::SampleTaken {
            sample: "S3".into(),
            item: item.clone(),
            bought_from: None,
            lab: "lab1".into(),
        },
    ));
    // Nor can anyone name a lab that was never approved.
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::SampleTaken {
            sample: "S4".into(),
            item,
            bought_from: None,
            lab: "friendly-lab".into(),
        },
    ));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 2, "{:?}", r.findings());
    assert!(
        r.findings()[0]
            .message
            .contains("manufacturer or the testing lab")
    );
    assert!(r.findings()[1].message.contains("not an approved lab"));
}

#[test]
fn only_the_batch_manufacturer_publishes_its_certificate() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let acme = w.acme.clone();
    let shop = w.shop.clone();
    let cert = |batch: &str| EntryBody::BatchCertificate {
        batch: batch.into(),
        document_sha256: "cd".repeat(32),
        issued_by: "Lagos Test Labs Ltd".into(),
        issued_on: "2026-10-02".into(),
    };
    log.push(w.sign(World::org("acme"), &acme, cert("B1")));
    let r = replay(&w, &log);
    assert!(r.findings().is_empty(), "{:?}", r.findings());
    log.push(w.sign(World::org("shop"), &shop, cert("B1")));
    log.push(w.sign(World::org("acme"), &acme, cert("B9")));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 2, "{:?}", r.findings());
}

/// A label run: printed before filling, undated, then given a lot per fill.
#[test]
fn label_run_is_split_into_lots_before_activation() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let acme = w.acme.clone();
    let mfr = Actor::Manufacturer { org: "acme".into() };
    let p = CommitmentParams::INSECURE_TEST;
    let run: Vec<ItemLeaf> = (0..4)
        .map(|i| {
            let id = format!("RUN{i:013}");
            ItemLeaf {
                commitment: commit_b64(&id, "SECRETSECRET", p).expect("commit"),
                public_id: id,
            }
        })
        .collect();
    let root = items_root(&run).expect("root");
    let split = |w: &mut World, new_batch: &str, from_seq: u32, to_seq: u32| {
        w.sign(
            World::org("acme"),
            &acme,
            EntryBody::BatchSplit {
                batch: "RUN".into(),
                new_batch: new_batch.into(),
                manufactured_on: "2026-11-02".into(),
                expires_on: Some("2028-11-02".into()),
                from_seq,
                to_seq,
            },
        )
    };
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchCreated {
            batch: "RUN".into(),
            product: "oil-5l".into(),
            manufactured_on: None,
            expires_on: None,
            carrier: Carrier::ScratchOff,
            quantity_cap: 4,
            items_root: root,
            commitment_params: p,
        },
    ));
    let first = log.len();
    // 0: an undated run cannot be activated.
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchActivated {
            batch: "RUN".into(),
        },
    ));
    // A spoiled label is destroyed before it is used.
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::Items {
            items: vec![run[3].public_id.clone()],
            actor: mfr,
            action: ItemAction::Destroy,
        },
    ));
    log.push(split(&mut w, "LOT1", 1, 2));
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchActivated {
            batch: "LOT1".into(),
        },
    ));
    // 4: item 2 already has a lot.
    log.push(split(&mut w, "LOT2", 2, 3));
    // 5: past the end of the run.
    log.push(split(&mut w, "LOT2", 3, 5));
    log.push(split(&mut w, "LOT2", 3, 4));

    let mut r = w.replayer();
    r.add_batch_items(BatchItems {
        batch: "RUN".into(),
        items: run.clone(),
    });
    for e in &log {
        r.push(e);
    }
    let found: Vec<_> = r
        .findings()
        .iter()
        .map(|f| (f.index as usize - first, f.message.as_str()))
        .collect();
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(found[0].0 == 0 && found[0].1.contains("label run has no dates"));
    assert!(found[1].0 == 4 && found[1].1.contains("already been given a lot"));
    assert!(found[2].0 == 5 && found[2].1.contains("not in a run of 4"));
    let state = |i: usize| r.item_state(&run[i].public_id).map(ItemState::name);
    assert_eq!(state(0), Some("activated"));
    assert_eq!(state(1), Some("activated"));
    assert_eq!(state(2), Some("created"));
    assert_eq!(state(3), Some("destroyed"));
}

#[test]
fn a_dated_batch_cannot_be_split() {
    let mut w = World::new();
    let mut log = w.honest_history();
    let acme = w.acme.clone();
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchSplit {
            batch: "B1".into(),
            new_batch: "B2".into(),
            manufactured_on: "2026-11-02".into(),
            expires_on: None,
            from_seq: 2,
            to_seq: 3,
        },
    ));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1);
    assert!(
        r.findings()[0].message.contains("label run"),
        "{:?}",
        r.findings()
    );
}

/// The honest history plus an approved regulator "agency" with its key.
fn with_regulator(w: &mut World, agency: &SigningKey) -> Vec<SignedEntry> {
    let mut log = w.honest_history();
    let admin = w.admin.clone();
    log.push(w.sign(
        EntrySigner::Admin,
        &admin,
        EntryBody::RegulatorApproved {
            org: "agency".into(),
            legal_name: "National Food and Drug Agency".into(),
            country: "NG".into(),
        },
    ));
    log.push(w.sign(
        EntrySigner::Admin,
        &admin,
        EntryBody::OrgKeyAdded {
            org: "agency".into(),
            key_id: key_id(&agency.verifying_key()),
            public_key: B64.encode(agency.verifying_key().as_bytes()),
        },
    ));
    log
}

fn confirm(product: Option<&str>) -> EntryBody {
    EntryBody::RegistrationConfirmed {
        regulator: "agency".into(),
        manufacturer: "acme".into(),
        product: product.map(Into::into),
        number: "A1-2345".into(),
        valid_until: Some("2028-01-31".into()),
    }
}

#[test]
fn a_regulator_confirms_registrations_and_recalls_batches() {
    let mut w = World::new();
    let agency = SigningKey::generate(&mut OsRng);
    let mut log = with_regulator(&mut w, &agency);
    log.push(w.sign(World::org("agency"), &agency, confirm(None)));
    log.push(w.sign(World::org("agency"), &agency, confirm(Some("oil-5l"))));
    log.push(w.sign(
        World::org("agency"),
        &agency,
        EntryBody::RegistrationWithdrawn {
            regulator: "agency".into(),
            manufacturer: "acme".into(),
            product: Some("oil-5l".into()),
            reason: "Failed inspection".into(),
        },
    ));
    log.push(w.sign(
        World::org("agency"),
        &agency,
        EntryBody::BatchRecalled {
            batch: "B1".into(),
            reason: "Contaminated".into(),
            country: None,
        },
    ));
    let r = replay(&w, &log);
    assert!(r.findings().is_empty(), "{:?}", r.findings());
}

#[test]
fn a_recall_in_one_country_is_a_regulators_and_leaves_the_batch_as_it_is() {
    let mut w = World::new();
    let agency = SigningKey::generate(&mut OsRng);
    let acme = w.acme.clone();
    let mut log = with_regulator(&mut w, &agency);
    let abroad = |country: &str| EntryBody::BatchRecalled {
        batch: "B1".into(),
        reason: "Not registered here".into(),
        country: Some(country.into()),
    };
    // Only a regulator recalls in one country; the company's own recall is everywhere.
    log.push(w.sign(World::org("acme"), &acme, abroad("GH")));
    log.push(w.sign(World::org("agency"), &agency, abroad("NG")));
    // The batch is not recalled everywhere, so its company still can recall it.
    log.push(w.sign(
        World::org("acme"),
        &acme,
        EntryBody::BatchRecalled {
            batch: "B1".into(),
            reason: "Contaminated".into(),
            country: None,
        },
    ));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 1, "{:?}", r.findings());
    assert!(r.findings()[0].message.contains("only a regulator"));
}

#[test]
fn only_the_named_regulator_confirms_and_only_real_products() {
    let mut w = World::new();
    let agency = SigningKey::generate(&mut OsRng);
    let acme = w.acme.clone();
    let shop = w.shop.clone();
    let mut log = with_regulator(&mut w, &agency);
    // A manufacturer cannot confirm its own registration.
    log.push(w.sign(World::org("acme"), &acme, confirm(None)));
    // Nor can a product be confirmed under a maker that does not make it.
    log.push(w.sign(
        World::org("agency"),
        &agency,
        EntryBody::RegistrationConfirmed {
            regulator: "agency".into(),
            manufacturer: "acme".into(),
            product: Some("someone-elses".into()),
            number: "X".into(),
            valid_until: None,
        },
    ));
    // A shop cannot recall stock.
    log.push(w.sign(
        World::org("shop"),
        &shop,
        EntryBody::BatchRecalled {
            batch: "B1".into(),
            reason: "No".into(),
            country: None,
        },
    ));
    let r = replay(&w, &log);
    assert_eq!(r.findings().len(), 3, "{:?}", r.findings());
    assert!(r.findings()[0].message.contains("approved regulator"));
    assert!(r.findings()[1].message.contains("not made by"));
    assert!(
        r.findings()[2]
            .message
            .contains("manufacturer or a regulator")
    );
}

#[test]
fn an_organisation_cannot_take_over_an_admin_or_service_key() {
    for take_service in [false, true] {
        let mut w = World::new();
        let mut log = w.honest_history();
        let admin = w.admin.clone();
        let service = w.service.clone();
        let stolen = if take_service {
            service.verifying_key()
        } else {
            admin.verifying_key()
        };
        log.push(w.sign(
            EntrySigner::Admin,
            &admin,
            EntryBody::OrgKeyAdded {
                org: "acme".into(),
                key_id: key_id(&stolen),
                public_key: B64.encode(stolen.as_bytes()),
            },
        ));
        // Later admin and service entries still belong to their real owners.
        log.push(w.sign(
            EntrySigner::Admin,
            &admin,
            EntryBody::ManufacturerApproved {
                org: "later".into(),
                legal_name: "Later Foods Ltd".into(),
                cac_number: None,
            },
        ));
        log.push(w.item(
            1,
            Actor::Consumer {
                account: "c2".into(),
            },
            ItemAction::Consume,
        ));
        let r = replay(&w, &log);
        assert_eq!(r.findings().len(), 1, "{:?}", r.findings());
        assert!(
            r.findings()[0].message.contains("already registered"),
            "{:?}",
            r.findings()
        );
    }
}
