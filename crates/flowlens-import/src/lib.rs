//! Import support for FlowLens.
//! Currently supports Fiddler Classic `CustomRules.js` parsing.

pub mod fiddler;

pub use fiddler::parse_fiddler_rules;
