use std::{env, fs, path::{Path, PathBuf}};
use sha2::{Digest, Sha256};

fn main() {
    tauri_build::build();
    let worker = "resources/lanepivot-engine/lanepivot.exe";
    println!("cargo:rerun-if-changed={worker}");
    let hash = Sha256::digest(fs::read(worker).expect("Run desktop/stage-engine.ps1 first"));
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    println!("cargo:rustc-env=LANEPIVOT_WORKER_SHA256={hex}");

    // NSIS installs the driver separately so upgrades can keep an identical loaded copy.
    // Keep an adjacent driver for Cargo and Tauri development builds, too.
    let driver = Path::new("resources/lanepivot-engine/WinDivert64.sys");
    println!("cargo:rerun-if-changed={}", driver.display());
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo did not provide OUT_DIR"));
    let target_dir = out_dir.ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "build"))
        .and_then(Path::parent)
        .expect("Could not find Cargo's executable directory");
    fs::copy(driver, target_dir.join("engine/WinDivert64.sys"))
        .expect("Could not stage WinDivert64.sys next to the routing worker");
}
