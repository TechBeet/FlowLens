# flowlens-fuzz — dual-ring decode fuzzing (M8 W3, plan §8.4 item 4)

Two `cargo-fuzz` targets over the user-mode dual-ring surface, gated in CI
as part of the W3 verification week (G3: "fuzz 无 P0"):

| target | surface | invariant |
|---|---|---|
| `decode_codecs` | `flowlens-abi` wire decoders (`PacketRecord`, `StartCaptureCmd`, `FlowAttrRecord`, `RuleSpec`) | accept ⇒ canonical re-encode decodes to the same bytes; no decoder panics; declared path/SID lengths stay inside their buffers; `RuleSpec::matches` never panics on any key |
| `section_image` | `SharedSection::from_mapped` (foreign mapping), push/pop on owned + mapped sections, raw `flowlens-ring` cursor math | a foreign descriptor cannot escape the section (offsets, zero capacity, cursor contradictions); every op script runs without panic; `commit_record` never creates free space |

## Running locally

```powershell
# needs nightly (rustup toolchain install nightly) + cargo install cargo-fuzz
cargo fuzz run decode_codecs -- -max_total_time=120 -max_len=4096
cargo fuzz run section_image  -- -max_total_time=120 -max_len=4096
```

### AddressSanitizer runtime on windows-msvc

`-Zsanitizer=address` links `clang_rt.asan_dynamic-x86_64.dll`, which the
rustup toolchain does **not** ship — it must come from an LLVM build
compatible with rustc's LLVM (checked with `rustc -vV`: LLVM 23.1.8 as of
this writing). If the fuzzer exits with `0xc0000135`
(`STATUS_DLL_NOT_FOUND`) or `0xc0000139` (`STATUS_ENTRYPOINT_NOT_FOUND`),
PATH-prepend a compatible copy, e.g. on a VS18 machine:

```powershell
$env:PATH = "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.53.36930\bin\Hostx64\x64;" + $env:PATH
```

The CI fuzz job probes every installed `clang_rt.asan_dynamic-x86_64.dll`
the same way (one-input launch) and falls back to `cargo fuzz run -s none`
with a workflow annotation when the runner has no compatible runtime.

Crashes land in `fuzz/artifacts/<target>/` (never committed; CI uploads
them as a workflow artifact when a run fails). New coverage units are
appended to `fuzz/corpus/<target>/` — commit interesting seeds only.

## Seeded corpus

* `decode_codecs/*_zeros.bin` — minimal *valid* inputs for each decoder
  (all-zero wire forms), so the fuzzer starts from "accepted" instead of
  having to discover the lengths by mutation alone.
* `section_image/valid_section.bin` — a byte-exact688-byte section
  image (`SectionHeader` + two `RingHeader`s,256-byte rings) as the
  driver's `IOCTL_GET_SECTION` hands it out; without it the validator
  would only ever see rejections.
