//! Nagiwrap vulnerability DB generator (distribution side only).
//!
//! Users never install this crate: it collects public vulnerability data,
//! normalizes it into the product's signed DB format and assembles
//! bundles. The product does not depend on it.
#![forbid(unsafe_code)]

pub mod build;
pub mod fetch;
pub mod model;
pub mod raw;
pub mod sign;
pub mod sources;
