fn main() {
    // `generate_context!` embeds the frontend at compile time, so plain
    // `cargo build --workspace` must not fail just because the frontend was
    // never built. Drop a placeholder page when ui/dist is absent (the
    // directory is gitignored anyway) so workspace gates stay decoupled from
    // the npm toolchain.
    let dist = std::path::Path::new("../../ui/dist");
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(dist).expect("create ui/dist placeholder dir");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><title>FlowLens</title><h1>frontend not built</h1>\
             <p>run: npm --prefix ui run build</p>",
        )
        .expect("write ui/dist placeholder");
    }
    tauri_build::build()
}
