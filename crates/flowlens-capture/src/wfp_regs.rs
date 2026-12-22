//! User-mode WFP registration path (M8 W2 item 4, plan 搂5.4).
//!
//! The service side of the attribution callout: open a **dynamic** BFE
//! session, add the `FWPM_CALLOUT0` under the shared
//! [`flowlens_abi::FLOWLENS_CALLOUT_KEY`], then add the filter that
//! references it 鈥?the documented `FwpmCalloutAdd0` 鈫?`FwpmFilterAdd0`
//! order (fwpmu.h). The kernel half (`FwpsCalloutRegister0`) lives in
//! `flowlens-driver`; until it registers, an inspection filter is
//! simply ignored by the engine (fwpmtypes.h), never a block.
//!
//! **Competitor avoidance (RE 搂1.3):** the reverse-engineered netfilter2
//! probes20+ rival AV/WFP drivers before it hooks, because two
//! terminating callouts on one flow produce verdicts neither vendor can
//! debug. FlowLens' attribution callout is `FWP_ACTION_CALLOUT_INSPECTION`
//! (non-terminating) so it can never fight them, and
//! [`avoidance_policy`] additionally refuses any *verdict*-producing
//! feature while a competitor is present. Rule push-down (capture-noise
//! filtering, no verdicts) stays on either way.

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmCalloutAdd0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FWPM_CALLOUT0,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_FLAG_NONE, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
    FWPM_LAYER_INBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER_UNIVERSAL, FWP_ACTION_CALLOUT_INSPECTION, FWP_EMPTY,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// `ERROR_ACCESS_DENIED` 鈥?what a non-elevated engine open returns.
///
/// These are **Win32 error codes**: `fwpmu.h`'s `fwpuclnt.dll` exports
/// return `DWORD` (0 = `ERROR_SUCCESS`), *not* NTSTATUS. The Wdk
/// bindings type the same exports as `NTSTATUS`, which reads the denied
/// code `5` as "success" and leaves every id at0 — observed while
/// writing this module, hence the Win32 bindings here.
const ERROR_ACCESS_DENIED: u32 = 5;
/// `FWP_E_ALREADY_EXISTS` (0x80320009): the callout key is already in
/// the engine (a second registration — another process, or a test that
/// got there first). The object we need exists, so the operation is
/// treated as success: registration is idempotent by intent.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
/// `FWP_E_WRONG_SESSION` (0x8032000C): a filter referenced a callout
/// that belongs to a *different* dynamic session — which happens while
/// a just-closed session's objects are still tearing down (observed on
/// the elevated CI runner: `FwpmFilterAdd0 failed: Win32 error
/// 2150760460`). Retryable with a beat; see `register_all_with_retry`.
const FWP_E_WRONG_SESSION: u32 = 0x8032_000C;

/// Everything the registration path can fail with; the Win32 error code
/// is kept verbatim so logs match `GetLastError`/debugger output.
#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    /// `FwpmEngineOpen0` refused the session (usually elevation).
    #[error("FwpmEngineOpen0 failed: Win32 error {0}")]
    EngineOpen(u32),
    /// `FwpmCalloutAdd0` refused the callout object.
    #[error("FwpmCalloutAdd0 failed: Win32 error {0}")]
    CalloutAdd(u32),
    /// `FwpmFilterAdd0` refused the filter object.
    #[error("FwpmFilterAdd0 failed: Win32 error {0}")]
    FilterAdd(u32),
    /// `FwpmEngineClose0` failed on the way out (objects may linger
    /// until the session times out 鈥?dynamic sessions still clean up).
    #[error("FwpmEngineClose0 failed: Win32 error {0}")]
    EngineClose(u32),
}

impl RegistrationError {
    /// Whether the failure means "needs elevation" (callers degrade to
    /// a loud skip instead of failing the suite, same as the ETW tier).
    pub fn access_denied(&self) -> bool {
        matches!(
            self,
            Self::EngineOpen(ERROR_ACCESS_DENIED)
                | Self::CalloutAdd(ERROR_ACCESS_DENIED)
                | Self::FilterAdd(ERROR_ACCESS_DENIED)
        )
    }

    /// Whether the failure means "a previous dynamic session's objects
    /// are still tearing down" — the operation succeeds once the BFE
    /// finished removing them (retry with a beat, see
    /// `register_all_with_retry`).
    pub(crate) fn transient(&self) -> bool {
        match self {
            Self::CalloutAdd(code) | Self::FilterAdd(code) => {
                *code == FWP_E_ALREADY_EXISTS || *code == FWP_E_WRONG_SESSION
            }
            _ => false,
        }
    }

    /// The raw code for test assertions (diagnostics).
    #[cfg(test)]
    fn code(&self) -> u32 {
        match self {
            Self::EngineOpen(c)
            | Self::CalloutAdd(c)
            | Self::FilterAdd(c)
            | Self::EngineClose(c) => *c,
        }
    }
}

/// `GUID` from the shared contract parts (`guiddef.h` field order).
fn guid_from(parts: flowlens_abi::GuidParts) -> GUID {
    GUID {
        data1: parts.data1,
        data2: parts.data2,
        data3: parts.data3,
        data4: parts.data4,
    }
}

/// The attribution callout's key (the one the driver registers with
/// `FwpsCalloutRegister0`).
fn callout_key() -> GUID {
    guid_from(flowlens_abi::FLOWLENS_CALLOUT_KEY)
}

/// Inbound packet-capture callout key (M8 P1).
fn packet_key_inbound() -> GUID {
    guid_from(flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_INBOUND)
}

/// Outbound packet-capture callout key (M8 P1).
fn packet_key_outbound() -> GUID {
    guid_from(flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_OUTBOUND)
}

/// A live dynamic BFE session holding one attribution callout + filter.
///
/// Dynamic (`FWPM_SESSION_FLAG_DYNAMIC`) means every object added here is
/// torn down by the engine when this handle closes 鈥?no orphan filters
/// if the service crashes, and each service start re-adds them fresh.
#[derive(Debug)]
pub struct WfpRegistration {
    engine: HANDLE,
    callout_id: u32,
    filter_id: u64,
    /// Runtime ids of the two packet-capture callouts + filters (M8 P1),
    /// zero until [`Self::register_packet_callouts`] runs.
    packet_in_callout: u32,
    packet_in_filter: u64,
    packet_out_callout: u32,
    packet_out_filter: u64,
}

impl WfpRegistration {
    /// Open a dynamic session (`RPC_C_AUTHN_WINNT` auth, local BFE).
    /// Fails with [`RegistrationError::EngineOpen`] 鈥?typically
    /// `ERROR_ACCESS_DENIED` without elevation.
    pub fn open() -> Result<Self, RegistrationError> {
        let mut session: FWPM_SESSION0 = unsafe { core::mem::zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine: HANDLE = core::ptr::null_mut();
        // SAFETY: null server/auth-identity = local engine with default
        // credentials (fwpmu.h); `session` outlives the call and the
        // engine copies it. All pointers are valid for the duration.
        let status = unsafe {
            FwpmEngineOpen0(
                core::ptr::null(),
                RPC_C_AUTHN_WINNT,
                core::ptr::null(),
                &session,
                &mut engine,
            )
        };
        if status != 0 {
            // ERROR_SUCCESS only
            return Err(RegistrationError::EngineOpen(status));
        }
        Ok(Self {
            engine,
            callout_id: 0,
            filter_id: 0,
            packet_in_callout: 0,
            packet_in_filter: 0,
            packet_out_callout: 0,
            packet_out_filter: 0,
        })
    }

    /// Add the attribution callout at `ALE_FLOW_ESTABLISHED_V4` and the
    /// match-all inspection filter that references it (fwpmu.h order:
    /// `FwpmCalloutAdd0` before `FwpmFilterAdd0`). Returns the runtime
    /// `(callout_id, filter_id)`.
    ///
    /// Design choices that make this safe next to competitor AVs:
    /// * `FWP_ACTION_CALLOUT_INSPECTION` 鈥?never returns block/permit,
    ///   so an unregistered callout means "ignore" (not "block"), and a
    ///   registered one cannot override anyone's verdict;
    /// * auto weight (`FWP_EMPTY`) and the built-in universal sub-layer 鈥?    ///   we never reorder or delete another vendor's filters;
    /// * zero conditions 鈥?attribution wants every flow at this layer.
    pub fn register_ale_flow_established(&mut self) -> Result<(u32, u64), RegistrationError> {
        // Display strings: the engine copies them during the calls, and
        // both buffers outlive the function body.
        let mut name: Vec<u16> = "FlowLens ALE attribution".encode_utf16().collect();
        name.push(0);
        let mut desc: Vec<u16> = "M8 W2 flow attribution (inspection only)"
            .encode_utf16()
            .collect();
        desc.push(0);

        let mut callout: FWPM_CALLOUT0 = unsafe { core::mem::zeroed() };
        callout.calloutKey = callout_key();
        callout.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: desc.as_mut_ptr(),
        };
        callout.flags = 0; // not persistent: the dynamic session re-adds
        callout.applicableLayer = FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4;
        let mut callout_id: u32 = 0;
        // SAFETY: `callout` is fully initialized, `sd` null = default
        // security descriptor (fwpmu.h), `callout_id` is a valid out slot.
        let status = unsafe {
            FwpmCalloutAdd0(
                self.engine,
                &callout,
                core::ptr::null_mut(),
                &mut callout_id,
            )
        };
        if status != 0 && status != FWP_E_ALREADY_EXISTS {
            // ERROR_SUCCESS only — or "already there", see the const doc.
            return Err(RegistrationError::CalloutAdd(status));
        }
        self.callout_id = callout_id;

        let mut filter: FWPM_FILTER0 = unsafe { core::mem::zeroed() };
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: desc.as_mut_ptr(),
        };
        filter.layerKey = FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4;
        filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
        filter.weight.r#type = FWP_EMPTY; // auto-weight, never reorders peers
        filter.numFilterConditions = 0; // match every flow at the layer
        filter.filterCondition = core::ptr::null_mut();
        filter.flags = FWPM_FILTER_FLAG_NONE;
        filter.action.r#type = FWP_ACTION_CALLOUT_INSPECTION;
        // Writing a union field is safe (only reads are unsafe): this
        // moves the callout key into the action's `calloutKey` arm —
        // the only arm a callout action uses.
        filter.action.Anonymous.calloutKey = callout_key();
        let mut filter_id: u64 = 0;
        // SAFETY: same initialization rules as the callout add; the
        // engine copies the structure before returning.
        let status =
            unsafe { FwpmFilterAdd0(self.engine, &filter, core::ptr::null_mut(), &mut filter_id) };
        if status != 0 {
            // ERROR_SUCCESS only
            return Err(RegistrationError::FilterAdd(status));
        }
        self.filter_id = filter_id;
        Ok((callout_id, filter_id))
    }

    /// Register the two packet-capture callouts + their match-all
    /// inspection filters (M8 P1: the WFP backend's packet source —
    /// `INBOUND_IPPACKET_V4` and `OUTBOUND_IPPACKET_V4`, one callout
    /// object per layer because `applicableLayer` is per object).
    /// Returns `(in_callout, in_filter, out_callout, out_filter)` ids.
    pub fn register_packet_callouts(&mut self) -> Result<(u32, u64, u32, u64), RegistrationError> {
        let directions = [
            (
                packet_key_inbound(),
                FWPM_LAYER_INBOUND_IPPACKET_V4,
                "FlowLens packet capture (in)",
            ),
            (
                packet_key_outbound(),
                FWPM_LAYER_OUTBOUND_IPPACKET_V4,
                "FlowLens packet capture (out)",
            ),
        ];
        for (index, (key, layer, name)) in directions.into_iter().enumerate() {
            let mut wide_name: Vec<u16> = name.encode_utf16().collect();
            wide_name.push(0);
            let mut wide_desc: Vec<u16> = "M8 P1 observation-only".encode_utf16().collect();
            wide_desc.push(0);

            let mut callout: FWPM_CALLOUT0 = unsafe { core::mem::zeroed() };
            callout.calloutKey = key;
            callout.displayData = FWPM_DISPLAY_DATA0 {
                name: wide_name.as_mut_ptr(),
                description: wide_desc.as_mut_ptr(),
            };
            callout.flags = 0; // not persistent: the dynamic session re-adds
            callout.applicableLayer = layer;
            let mut callout_id: u32 = 0;
            // SAFETY: fully initialized structures, null sd = default
            // security descriptor (fwpmu.h); ids are valid out slots.
            let status = unsafe {
                FwpmCalloutAdd0(
                    self.engine,
                    &callout,
                    core::ptr::null_mut(),
                    &mut callout_id,
                )
            };
            if status != 0 && status != FWP_E_ALREADY_EXISTS {
                return Err(RegistrationError::CalloutAdd(status));
            }

            let mut filter: FWPM_FILTER0 = unsafe { core::mem::zeroed() };
            filter.displayData = FWPM_DISPLAY_DATA0 {
                name: wide_name.as_mut_ptr(),
                description: wide_desc.as_mut_ptr(),
            };
            filter.layerKey = layer;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.weight.r#type = FWP_EMPTY; // auto-weight, never reorders peers
            filter.numFilterConditions = 0; // every packet at this layer
            filter.filterCondition = core::ptr::null_mut();
            filter.flags = FWPM_FILTER_FLAG_NONE;
            // Inspection-only: never blocks, ignored until the kernel
            // callout registers (fwpmtypes.h) — observe, don't interfere.
            filter.action.r#type = FWP_ACTION_CALLOUT_INSPECTION;
            filter.action.Anonymous.calloutKey = key;
            let mut filter_id: u64 = 0;
            // SAFETY: as the callout add above.
            let status = unsafe {
                FwpmFilterAdd0(self.engine, &filter, core::ptr::null_mut(), &mut filter_id)
            };
            if status != 0 {
                return Err(RegistrationError::FilterAdd(status));
            }

            if index == 0 {
                self.packet_in_callout = callout_id;
                self.packet_in_filter = filter_id;
            } else {
                self.packet_out_callout = callout_id;
                self.packet_out_filter = filter_id;
            }
        }
        Ok(self.packet_ids())
    }

    /// `(in_callout, in_filter, out_callout, out_filter)` ids (0 before
    /// [`Self::register_packet_callouts`]).
    pub fn packet_ids(&self) -> (u32, u64, u32, u64) {
        (
            self.packet_in_callout,
            self.packet_in_filter,
            self.packet_out_callout,
            self.packet_out_filter,
        )
    }

    /// Runtime callout id (0 before [`Self::register_ale_flow_established`]).
    pub fn callout_id(&self) -> u32 {
        self.callout_id
    }

    /// Runtime filter id (0 before registration).
    pub fn filter_id(&self) -> u64 {
        self.filter_id
    }
}

// SAFETY: the only field is the BFE engine handle, which the Windows
// handle model explicitly allows to move between threads (it is not
// tied to thread affinity); the registration below is handed to a
// process-wide static that outlives any single thread.
unsafe impl Send for WfpRegistration {}

/// The service process's registration: one dynamic BFE session holding
/// the attribution callout + filter and both packet callouts + filters.
///
/// Dynamic (`FWPM_SESSION_FLAG_DYNAMIC`) means every object here dies
/// with the handle — a service exit or crash cleans up after itself,
/// and the next start re-registers through [`ensure_registered`].
static REGISTRATION: std::sync::Mutex<Option<WfpRegistration>> = std::sync::Mutex::new(None);

/// Register the full WFP stack once per process (attribution + packet
/// capture, M8 P1). Idempotent: after a success this is a no-op; after
/// a failure the next call retries (the objects never half-exist — the
/// dynamic session is either alive with everything or gone).
///
/// Must run elevated: `FwpmCalloutAdd0`/`FwpmFilterAdd0` need admin —
/// the service runs as LocalSystem, and an elevated console qualifies;
/// a non-elevated host never selected the WFP backend in the first
/// place (the device probe fails first).
pub fn ensure_registered() -> Result<(), RegistrationError> {
    let mut guard = REGISTRATION.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_some() {
        return Ok(());
    }
    *guard = Some(register_all_with_retry()?);
    Ok(())
}

/// Open a fresh dynamic session and register the whole stack
/// (attribution + both packet directions), retrying transient BFE
/// errors: a dynamic session's objects are removed *asynchronously*
/// when its handle closes, so a registration racing a just-finished one
/// can hit the old callout (already-exists) or have its filter
/// reference that foreign callout (wrong-session) — wait for the
/// teardown and rebuild inside OUR session, where the filter is legal.
fn register_all_with_retry() -> Result<WfpRegistration, RegistrationError> {
    for attempt in 0..4 {
        let outcome = (|| -> Result<WfpRegistration, RegistrationError> {
            let mut registration = WfpRegistration::open()?;
            registration.register_ale_flow_established()?;
            registration.register_packet_callouts()?;
            Ok(registration)
        })();
        match outcome {
            Ok(registration) => return Ok(registration),
            Err(err) if err.transient() && attempt < 3 => {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("the loop returns on every path")
}

/// Drop the process-wide registration (closes the dynamic session, so
/// every object goes with it). Tests call this before releasing the
/// BFE lock so the next same-key test starts from a clean engine;
/// production keeps the registration for the process lifetime.
#[cfg(test)]
pub(crate) fn reset_registration_for_tests() {
    let mut guard = REGISTRATION.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

impl Drop for WfpRegistration {
    fn drop(&mut self) {
        // SAFETY: the engine handle came from a successful
        // `FwpmEngineOpen0`, is closed exactly once (Drop), and the
        // dynamic session removes our objects with it.
        let status = unsafe { FwpmEngineClose0(self.engine) };
        debug_assert!(status == 0, "FwpmEngineClose0 failed: Win32 error {status}");
    }
}

// ---------------------------------------------------------------------------
// Competitor callout detection + avoidance policy (RE 搂1.3).
// ---------------------------------------------------------------------------

/// Competitor AV/WFP driver and service names found probing each other in
/// the reverse-engineering pass (RE 搂1.3: `sub_140011CB0` walks
/// `SYSTEM\ControlSet001\services\%s` against exactly this set 鈥?/// Kaspersky `klwfp`/`klwtp`, Norton `nisdrv`/`symnets`, Bitdefender
/// `BdNet`/`bdfwfpf*`/`BdDci*`, ESET `epfwwf*`, Avast/AVG `aswstm`,
/// netfilter2 itself, ...).
pub const COMPETITOR_DRIVERS: [&str; 26] = [
    "klwfp",
    "klwtp",
    "nisdrv",
    "symnets",
    "amoncdw8",
    "amoncdw7",
    "BdNet",
    "fpnetcon",
    "iwdmwfp",
    "swi_callout",
    "sntp",
    "gpfltdrv",
    "fsni",
    "bdfwfpf_pc",
    "bdfwfpf",
    "BdDci",
    "BdDci4",
    "epfwwfp",
    "epfwwfpr",
    "aswstm",
    "netfilter2",
    "acsock",
    "entstmg",
    "entsagnt",
    "DellOptimizer",
    "webssx",
];

/// Which competitors are present, given an arbitrary presence check 鈥?/// pure so tests can fake an infected host without touching the registry.
pub fn detect_competitors(check: impl Fn(&str) -> bool) -> Vec<&'static str> {
    COMPETITOR_DRIVERS
        .iter()
        .copied()
        .filter(|name| check(name))
        .collect()
}

/// Default presence check: the service key exists (the exact probe the
/// RE pass observed in netfilter2) **or** the driver file sits in
/// `System32\drivers`. Read-only, no elevation required.
pub fn service_or_driver_present(name: &str) -> bool {
    service_key_present(name)
        || std::path::Path::new(r"C:\Windows\System32\drivers")
            .join(format!("{name}.sys"))
            .exists()
}

/// `HKLM\SYSTEM\CurrentControlSet\Services\<name>` readable?
fn service_key_present(name: &str) -> bool {
    let path: Vec<u16> = format!(r"SYSTEM\CurrentControlSet\Services\{name}")
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `path` is null-terminated, `key` is a valid out slot; the
    // key is closed on success (registry API, not a resource we own).
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
    if status == 0 {
        // SAFETY: a zero status means `key` is open and must be closed.
        unsafe { RegCloseKey(key) };
        true
    } else {
        false
    }
}

/// What the service does about competitor callouts (plan W2 item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvoidancePolicy {
    /// Competitor names found present (empty = clean host).
    pub detected: Vec<&'static str>,
    /// Attribution registration stays on either way: the callout is
    /// inspection-only, so it cannot produce a competing verdict.
    pub register_attribution: bool,
    /// Terminating (block/permit) verdicts are refused while any
    /// competitor is present 鈥?two terminating callouts on one flow is
    /// the exact conflict the RE pass shows competitors probing for.
    /// Rule push-down carries no verdicts and stays on regardless.
    pub allow_verdicts: bool,
}

/// Derive the avoidance policy from a detection result.
pub fn avoidance_policy(detected: &[&'static str]) -> AvoidancePolicy {
    AvoidancePolicy {
        detected: detected.to_vec(),
        register_attribution: true,
        allow_verdicts: detected.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The BFE callout keys are process-global: two tests adding the
    /// SAME key in parallel get `FWP_E_ALREADY_EXISTS` (observed on the
    /// elevated CI runner where these tests actually execute — the
    /// non-elevated local host skips them all). Serialize the tests
    /// that register the attribution key.
    static BFE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The list is a transcription contract with RE §1.3:26 names, no
    /// duplicates, the headline vendors all present.
    #[test]
    fn competitor_list_matches_the_re_contract() {
        assert_eq!(COMPETITOR_DRIVERS.len(), 26, "RE 搂1.3 name count");
        let mut sorted: Vec<&str> = COMPETITOR_DRIVERS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 26, "no duplicate probes");
        for must in [
            "klwfp",
            "nisdrv",
            "symnets",
            "aswstm",
            "netfilter2",
            "BdNet",
            "epfwwfp",
        ] {
            assert!(
                COMPETITOR_DRIVERS.contains(&must),
                "{must} is in the RE list"
            );
        }
    }

    #[test]
    fn detection_is_exactly_the_names_the_check_accepts() {
        let detected = detect_competitors(|name| matches!(name, "aswstm" | "klwfp" | "nope"));
        assert_eq!(detected, vec!["klwfp", "aswstm"], "RE order preserved");
        assert!(detect_competitors(|_| false).is_empty());
        assert_eq!(detect_competitors(|_| true).len(), COMPETITOR_DRIVERS.len());
    }

    /// The default presence check answers for real registry state: an
    /// always-present Windows service detects, a nonsense name does not.
    #[test]
    fn presence_check_reads_real_service_keys() {
        assert!(
            service_or_driver_present("Tcpip"),
            "the TCP/IP service key exists on every Windows host"
        );
        assert!(
            !service_or_driver_present("flowlens_nonexistent_probe_xyz"),
            "absent name stays absent"
        );
    }

    #[test]
    fn verdicts_are_refused_only_while_a_competitor_is_present() {
        let clean = avoidance_policy(&[]);
        assert!(clean.register_attribution);
        assert!(clean.allow_verdicts, "clean host may verdict");
        assert!(clean.detected.is_empty());

        let contested = avoidance_policy(&["aswstm"]);
        assert!(
            contested.register_attribution,
            "attribution never conflicts (inspection only)"
        );
        assert!(!contested.allow_verdicts, "no double verdicts vs an AV");
        assert_eq!(contested.detected, vec!["aswstm"]);
    }

    /// The full registration path against the live BFE: opens, adds the
    /// callout + inspection filter, and cleans up through the dynamic
    /// session on drop. Non-elevated hosts degrade to a loud skip (the
    /// same contract as the ETW tier in flowlens-procattr).
    #[test]
    fn registration_path_opens_adds_and_cleans_up() {
        let _bfe = BFE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner()); // same-key tests must not race
        let registration = match register_all_with_retry() {
            Ok(reg) => reg,
            Err(err) if err.access_denied() => {
                eprintln!("skipping: BFE engine needs elevation ({err})");
                return;
            }
            Err(err) => panic!("registration failed unexpectedly: {err}"),
        };
        let (callout_id, filter_id) = (registration.callout_id(), registration.filter_id());
        assert_ne!(callout_id, 0, "the engine assigned a runtime id");
        assert_ne!(filter_id, 0, "the filter got an id too");
        assert_eq!(registration.callout_id(), callout_id);
        assert_eq!(registration.filter_id(), filter_id);
        // Drop closes the dynamic session: engine removes our objects.
        drop(registration);
    }

    /// Error classification stays honest about the Win32 code it carries.
    #[test]
    fn errors_classify_access_denied_by_code() {
        assert!(RegistrationError::EngineOpen(ERROR_ACCESS_DENIED).access_denied());
        assert!(RegistrationError::FilterAdd(ERROR_ACCESS_DENIED).access_denied());
        assert!(
            !RegistrationError::EngineOpen(87).access_denied(),
            "ERROR_INVALID_PARAMETER"
        );
        assert_eq!(
            RegistrationError::CalloutAdd(ERROR_ACCESS_DENIED).code(),
            ERROR_ACCESS_DENIED
        );
    }

    /// M8 P1: both packet directions register a callout + inspection
    /// filter with non-zero runtime ids (live BFE on an elevated host;
    /// loud skip otherwise — same contract as the attribution test).
    #[test]
    fn packet_callouts_register_for_both_directions() {
        let _bfe = BFE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner()); // register_all also adds the attribution key
        let registration = match register_all_with_retry() {
            Ok(reg) => reg,
            Err(err) if err.access_denied() => {
                eprintln!("skipping: BFE engine needs elevation ({err})");
                return;
            }
            Err(err) => panic!("registration failed unexpectedly: {err}"),
        };
        let (in_callout, in_filter, out_callout, out_filter) = registration.packet_ids();
        assert_ne!(in_callout, 0, "inbound callout id assigned");
        assert_ne!(in_filter, 0, "inbound filter id assigned");
        assert_ne!(out_callout, 0, "outbound callout id assigned");
        assert_ne!(out_filter, 0, "outbound filter id assigned");
        // Drop closes the dynamic session: every object goes with it.
        drop(registration);
    }

    /// The process-wide registration is idempotent (the service can be
    /// constructed more than once per process in tests/consoles).
    #[test]
    fn ensure_registered_is_idempotent() {
        let _bfe = BFE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner()); // same-key tests must not race
        if let Err(err) = ensure_registered() {
            if err.access_denied() {
                eprintln!("skipping: registration needs elevation ({err})");
                return;
            }
            panic!("registration failed unexpectedly: {err}");
        }
        // Second call: no-op success (already registered).
        ensure_registered().expect("second call is a no-op");
        // Release the key before the BFE lock drops, so a later same-key
        // test (registration_path...) sees a clean engine.
        reset_registration_for_tests();
    }
}
