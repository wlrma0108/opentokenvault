//! # otv-core
//!
//! Core building blocks of **OpenTokenVault (OTV)**:
//!
//! * [`detect`] – detectors for Korean personal / financial identifiers
//!   (주민등록번호·외국인등록번호, card PAN, mobile phone, e-mail) with
//!   structural validation (date check, Luhn) to keep false positives low.
//! * [`mask`] – policy-driven masking of plain text and JSON documents
//!   (irreversible redaction by default; partial masking; vault tokenization).
//! * [`vault`] – reversible tokenization backed by AES-256-GCM envelope
//!   encryption with DEK rotation before the GCM random-nonce safety limit.
//! * [`audit`] – an append-only, SHA-256 hash-chained audit log whose
//!   integrity can be verified offline.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod detect;
pub mod mask;
pub mod vault;

pub use audit::{verify_with_anchor, AuditError, AuditLog, VerifyReport};
pub use detect::{Detector, Finding, PiiKind};
pub use mask::{MaskMode, MaskStats, Masker, Policy, PolicyError};
pub use vault::{Vault, VaultError};
