//! Engine communication / initialization protocol (reverse-engineering §8.5,
//! `sub_4696E0`).
//!
//! `sub_4696E0` is the UI-side entry that prepares the Engine: it reads the
//! configuration root key, optionally a `RulesProfiles` set, falls back to
//! the default profile `Main`, and then initializes the engine components in
//! a fixed order before handing the assembled block to `loc_467AD0`.
//!
//! Recovered fragment (§8.5):
//!
//! ```c
//! result = sub_425FA0("HTTPDebuggerPro");      // read config root key
//! if (result) {
//!     sub_467650();
//!     if (sub_425FA0("RulesProfiles")) { ... loc_469AF0 ... }
//!     else {
//!         if (a3 && !loc_469950(a2)) goto LABEL_4;
//!         loc_413550(Block, "Main", 4);        // default profile "Main"
//!         loc_467E80(v9, Block);
//!         // initialize engine components in order:
//!         loc_46AEE0 / loc_46BB00 / loc_46C620 / loc_46D140 /
//!         loc_46D9A0 / loc_46E6D0 / sub_470E60 / loc_46F1E0 /
//!         loc_468640 / loc_468100
//!         loc_467AD0(this, v9);
//!     }
//! }
//! ```
//!
//! The driver IOCTL numbers and the Engine-internal wire protocol are **not**
//! reverse-engineered (§13: they live in the Engine/driver binary). This
//! module models only the UI-visible initialization sequence and the
//! configuration keys it touches.

/// Configuration root key read by `sub_425FA0` (§8.5).
pub const CONFIG_ROOT_KEY: &str = "HTTPDebuggerPro";
/// Rules-profile set key (§8.5); when present, `loc_469AF0` runs instead of
/// the default-profile path.
pub const RULES_PROFILES_KEY: &str = "RulesProfiles";
/// Default profile name (`loc_413550(Block, "Main", 4)`, §8.5).
pub const DEFAULT_PROFILE: &str = "Main";

/// Engine components initialized in order by `sub_4696E0` (§8.5). The
/// addresses are the UI-side initializer routines; the names are
/// descriptive placeholders (the binary carries no symbols).
pub const ENGINE_COMPONENT_INIT_ORDER: &[&str] = &[
    "loc_46AEE0",
    "loc_46BB00",
    "loc_46C620",
    "loc_46D140",
    "loc_46D9A0",
    "loc_46E6D0",
    "sub_470E60",
    "loc_46F1E0",
    "loc_468640",
    "loc_468100",
];

/// Which profile-resolution branch `sub_4696E0` takes (§8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileSource {
    /// A `RulesProfiles` set exists; `loc_469AF0` handles it.
    RulesProfiles,
    /// No rules set; the default `Main` profile is used.
    DefaultMain,
}

/// The resolved engine-initialization plan produced by `sub_4696E0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineInitPlan {
    /// Config root key that was found.
    pub config_root: String,
    /// Which profile branch was taken.
    pub profile_source: ProfileSource,
    /// Profile name (always `Main` for the default branch).
    pub profile: String,
    /// Ordered component initializers to run.
    pub components: Vec<&'static str>,
}

/// Resolve the engine init plan the way `sub_4696E0` does (§8.5).
///
/// `has_config_root` = `sub_425FA0("HTTPDebuggerPro")` returned non-null.
/// `has_rules_profiles` = `sub_425FA0("RulesProfiles")` returned non-null.
/// Returns `None` when the config root is absent (the whole block is skipped).
pub fn resolve_init_plan(
    has_config_root: bool,
    has_rules_profiles: bool,
) -> Option<EngineInitPlan> {
    if !has_config_root {
        return None;
    }
    let (profile_source, profile) = if has_rules_profiles {
        (ProfileSource::RulesProfiles, String::new())
    } else {
        (ProfileSource::DefaultMain, DEFAULT_PROFILE.to_string())
    };
    Some(EngineInitPlan {
        config_root: CONFIG_ROOT_KEY.to_string(),
        profile_source,
        profile,
        components: ENGINE_COMPONENT_INIT_ORDER.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_keys() {
        assert_eq!(CONFIG_ROOT_KEY, "HTTPDebuggerPro");
        assert_eq!(RULES_PROFILES_KEY, "RulesProfiles");
        assert_eq!(DEFAULT_PROFILE, "Main");
    }

    #[test]
    fn test_component_order() {
        assert_eq!(ENGINE_COMPONENT_INIT_ORDER.len(), 10);
        assert_eq!(ENGINE_COMPONENT_INIT_ORDER[0], "loc_46AEE0");
        assert_eq!(ENGINE_COMPONENT_INIT_ORDER[9], "loc_468100");
    }

    #[test]
    fn test_no_config_root_skips() {
        assert!(resolve_init_plan(false, false).is_none());
        assert!(resolve_init_plan(false, true).is_none());
    }

    #[test]
    fn test_default_main_profile() {
        let plan = resolve_init_plan(true, false).unwrap();
        assert_eq!(plan.profile_source, ProfileSource::DefaultMain);
        assert_eq!(plan.profile, "Main");
        assert_eq!(plan.components.len(), 10);
    }

    #[test]
    fn test_rules_profiles_branch() {
        let plan = resolve_init_plan(true, true).unwrap();
        assert_eq!(plan.profile_source, ProfileSource::RulesProfiles);
        assert!(plan.profile.is_empty());
    }
}
