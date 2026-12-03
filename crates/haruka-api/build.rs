use std::path::Path;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_web_dist)");
    println!("cargo:rerun-if-changed=../../web/dist");
    println!("cargo:rerun-if-changed=assets");

    if Path::new("../../web/dist/index.html").exists() {
        println!("cargo:rustc-cfg=has_web_dist");
    }
}
