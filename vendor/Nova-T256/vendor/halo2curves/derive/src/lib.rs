#![cfg_attr(not(feature = "std"), no_std)]

mod field;
mod utils;

#[proc_macro]
pub fn impl_field(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    field::impl_field(input, false)
}

/// Generates the six-limb field arithmetic used by the Tom/Jerry-384 cycle.
#[proc_macro]
pub fn impl_tom_jerry_384_field(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    field::impl_field(input, true)
}
