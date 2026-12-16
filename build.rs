// pedigree-tray shows its prompt with TaskDialogIndirect, which exists only in version 6 of the common controls.
// Windows loads that version only for a program whose manifest asks for it, so the tray app gets one embedded.
fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows-msvc") {
        println!("cargo:rustc-link-arg-bin=pedigree-tray=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=pedigree-tray=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }
    println!("cargo:rerun-if-changed=build.rs");
}
