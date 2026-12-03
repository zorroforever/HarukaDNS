use std::path::Path;

fn emit_rerun_recursive(dir: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            emit_rerun_recursive(&path);
        } else {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_web_dist)");
    emit_rerun_recursive(Path::new("../../web/dist"));
    emit_rerun_recursive(Path::new("assets"));

    if Path::new("../../web/dist/index.html").exists() {
        println!("cargo:rustc-cfg=has_web_dist");
    }
}
