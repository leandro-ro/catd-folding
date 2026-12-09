//! The Credential-Authorized Transparency Dictionary (CATD) construction for key transparency.

pub mod gadgets;
pub mod suite256;
pub mod suite384;
mod wire;
/// The default CATD deployment uses Tom/Jerry-256.
pub use suite256::*;
