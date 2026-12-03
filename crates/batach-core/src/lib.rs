//! Batach core domain: everything the API, the verifier and the mobile app
//! must agree on exactly. Nothing in this crate does I/O.

pub mod codes;
pub mod commitment;
pub mod entry;
pub mod state;
pub mod verdict;

/// Identifier of an organisation (manufacturer or retailer).
pub type OrgId = String;
/// Public identifier of an item, printed as the outer QR.
pub type PublicId = String;
/// Identifier of a batch.
pub type BatchId = String;
/// Identifier of a product line.
pub type ProductId = String;

/// Milliseconds since the Unix epoch.
pub type UnixMillis = i64;
