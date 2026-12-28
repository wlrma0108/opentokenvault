//! # otv-core
//!
//! Core building blocks of **OpenTokenVault (OTV)**:
//!
//! * [`detect`] – detectors for Korean personal / financial identifiers
//!   (주민등록번호·외국인등록번호, card PAN, phone, e-mail, bank account,
//!   street address, personal name) with structural validation (date check,
//!   Luhn, IIN) or required context to keep false positives low.
//! * [`mask`] – policy-driven masking of plain text and JSON documents
//!   (irreversible redaction by default; partial masking; numbered markers).
//! * [`encoded`] – the same masking inside base64 attachments and `data:`
//!   URLs, refusing what cannot be decoded to text.
//! * [`restore`] – numbered markers for one request, and putting the
//!   originals back into the answer to that request.
//! * [`audit`] – an append-only, SHA-256 hash-chained audit log whose
//!   integrity can be verified offline.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod detect;
pub mod encoded;
pub mod mask;
pub mod names;
mod names_data;
pub mod restore;
pub mod secrets;
mod table;

pub use audit::{
    verify_with, verify_with_anchor, AuditError, AuditLog, AuditSigner, AuditVerifier, Checks,
    LogOptions, VerifyReport,
};
pub use detect::{Detector, Finding, PiiKind};
pub use encoded::{Inspection, PdfReader, Uninspectable};
pub use mask::{MaskMode, MaskStats, Masker, Policy, PolicyError};
pub use restore::{Markers, SseRestorer};
