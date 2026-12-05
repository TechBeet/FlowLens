//! Error message text library — verbatim strings from §10 of the
//! reverse-engineering doc (`0xae5190`–`0xae558c`).
//!
//! These strings are used by `server.rs` for schema/argument validation
//! and protocol negotiation errors. They are intentionally kept as
//! constants so they can be compared byte-for-byte against the
//! reverse-engineered binary.

// ─── §10.1 Schema / argument validation errors ──────────────────────────

/// `' must be an object`
pub const MUST_BE_OBJECT: &str = "' must be an object";
/// `schema at '`
pub const SCHEMA_AT: &str = "schema at '";
/// `' must be a string`
pub const MUST_BE_STRING: &str = "' must be a string";
/// `schema type at '`
pub const SCHEMA_TYPE_AT: &str = "schema type at '";
/// `arguments must be an object`
pub const ARGUMENTS_MUST_BE_OBJECT: &str = "arguments must be an object";
/// `' must be of type `
pub const MUST_BE_OF_TYPE: &str = "' must be of type ";
/// `argument '`
pub const ARGUMENT_PREFIX: &str = "argument '";
/// `value at '`
pub const VALUE_AT: &str = "value at '";
/// `' is not one of the allowed values`
pub const NOT_ALLOWED_VALUE: &str = "' is not one of the allowed values";
/// `' is below its minimum`
pub const BELOW_MINIMUM: &str = "' is below its minimum";
/// `' is above its maximum`
pub const ABOVE_MAXIMUM: &str = "' is above its maximum";
/// `missing required argument '`
pub const MISSING_REQUIRED_ARGUMENT: &str = "missing required argument '";
/// `missing required value '`
pub const MISSING_REQUIRED_VALUE: &str = "missing required value '";
/// `unknown argument '`
pub const UNKNOWN_ARGUMENT: &str = "unknown argument '";
/// `unknown value '`
pub const UNKNOWN_VALUE: &str = "unknown value '";
/// `unknown tool '`
pub const UNKNOWN_TOOL: &str = "unknown tool '";
/// `' has no usable input schema`
pub const NO_USABLE_INPUT_SCHEMA: &str = "' has no usable input schema";
/// `tool '`
pub const TOOL_PREFIX: &str = "tool '";
/// `' success value must be an object`
pub const SUCCESS_VALUE_MUST_BE_OBJECT: &str = "' success value must be an object";
/// `' has no usable output schema`
pub const NO_USABLE_OUTPUT_SCHEMA: &str = "' has no usable output schema";
/// `' has an unusable schema`
pub const UNUSABLE_SCHEMA: &str = "' has an unusable schema";

// ─── §10.2 Protocol / negotiation errors ────────────────────────────────

/// `Unsupported protocol version`
pub const UNSUPPORTED_PROTOCOL_VERSION: &str = "Unsupported protocol version";
/// `supported`
pub const SUPPORTED: &str = "supported";
/// `requested`
pub const REQUESTED: &str = "requested";
/// `invalid required _meta field `
pub const INVALID_REQUIRED_META_FIELD: &str = "invalid required _meta field ";
/// `initialize requires protocolVersion`
pub const INITIALIZE_REQUIRES_PROTOCOL_VERSION: &str = "initialize requires protocolVersion";
/// `initialize requires capabilities object`
pub const INITIALIZE_REQUIRES_CAPABILITIES: &str = "initialize requires capabilities object";
/// `initialize requires clientInfo name and version`
pub const INITIALIZE_REQUIRES_CLIENT_INFO: &str = "initialize requires clientInfo name and version";
/// `notifications/initialized must not carry an id`
pub const INITIALIZED_MUST_NOT_CARRY_ID: &str = "notifications/initialized must not carry an id";
/// `Method not found: `
pub const METHOD_NOT_FOUND_PREFIX: &str = "Method not found: ";

// ─── Runtime / bridge errors ────────────────────────────────────────────

/// `' is registered but not implemented`
pub const REGISTERED_NOT_IMPLEMENTED: &str = "' is registered but not implemented";
/// `transaction %u is not in the session` (format string)
pub const TRANSACTION_NOT_IN_SESSION: &str = "transaction %u is not in the session";
/// `the body could not be written to a temporary file`
pub const BODY_WRITE_FAILED: &str = "the body could not be written to a temporary file";

// ─── §9.7 / §9.8 protocol gating & client-side validation ───────────────

/// `protocol negotiation must complete before operations` (`sub_49AFC0`, §1.2).
pub const NEGOTIATION_REQUIRED: &str = "protocol negotiation must complete before operations";
/// `diagnose_capture returned a result that does not match its output schema.`
/// (`0xae3270`, §9.8 client-side schema check).
pub const SCHEMA_MISMATCH_PREFIX: &str =
    " returned a result that does not match its output schema.";
/// `ttlMs` / `cacheScope` are rejected by the client-side validator (§9.8).
pub const REJECTED_TTL_FIELD: &str = "ttlMs";
/// `cacheScope` is rejected by the client-side validator (§9.8).
pub const REJECTED_CACHE_SCOPE_FIELD: &str = "cacheScope";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validation_constants() {
        assert_eq!(MUST_BE_OBJECT, "' must be an object");
        assert_eq!(ARGUMENTS_MUST_BE_OBJECT, "arguments must be an object");
        assert_eq!(MISSING_REQUIRED_ARGUMENT, "missing required argument '");
        assert_eq!(UNKNOWN_TOOL, "unknown tool '");
    }

    #[test]
    fn test_protocol_constants() {
        assert_eq!(UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version");
        assert_eq!(INVALID_REQUIRED_META_FIELD, "invalid required _meta field ");
        assert_eq!(METHOD_NOT_FOUND_PREFIX, "Method not found: ");
        assert_eq!(
            INITIALIZED_MUST_NOT_CARRY_ID,
            "notifications/initialized must not carry an id"
        );
        assert_eq!(
            NEGOTIATION_REQUIRED,
            "protocol negotiation must complete before operations"
        );
        assert_eq!(REJECTED_TTL_FIELD, "ttlMs");
        assert_eq!(REJECTED_CACHE_SCOPE_FIELD, "cacheScope");
    }
}
