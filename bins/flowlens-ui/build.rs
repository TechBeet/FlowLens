fn main() {
    // `generate_context!` embeds the frontend at compile time, so plain
    // `cargo build --workspace` must not fail just because the frontend was
    // never built. Drop a placeholder page when ui/dist is absent (the
    // directory is gitignored anyway) so workspace gates stay decoupled from
    // the npm toolchain.
    let manifest =
        std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist = manifest.join("../../ui/dist");
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(&dist).expect("create ui/dist placeholder dir");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><title>FlowLens</title><h1>frontend not built</h1>\
             <p>run: npm --prefix ui run build</p>",
        )
        .expect("write ui/dist placeholder");
    }

    // Re-embed rule: `generate_context!` reads ui/dist while main.rs is
    // compiled, but ui/ lives *outside* this package, so cargo's default
    // change detection never notices a rebuilt frontend (the smoke probes
    // silently ran against a stale embedded UI that way). Hash the dist
    // tree into OUT_DIR instead: a changed frontend changes a tracked
    // build output, which forces main.rs to recompile with fresh assets.
    println!("cargo:rerun-if-changed={}", dist.display());
    let stamp = hash_tree(&dist);
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out.join("frontend.stamp"), stamp).expect("write frontend stamp");

    tauri_build::build()
}

/// FNV-1a over every file in `root` (sorted by relative path): any edit,
/// addition or removal in the frontend changes the stamp bytes.
fn hash_tree(root: &std::path::Path) -> String {
    let mut files = Vec::new();
    collect_files(root, root, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a offset basis
    for (rel, bytes) in &files {
        for chunk in [rel.as_bytes(), &[0xff], bytes] {
            for b in chunk {
                hash ^= u64::from(*b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3); // FNV prime
            }
        }
    }
    format!("frontend:{hash:016x}:{} files", files.len())
}

fn collect_files(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if let Ok(bytes) = std::fs::read(&path) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, bytes));
        }
    }
}
