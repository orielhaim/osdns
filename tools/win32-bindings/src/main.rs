use std::path::Path;

fn main() {
    let tool = Path::new(env!("CARGO_MANIFEST_DIR"));
    windows_bindgen::builder()
        .output(tool.join("../../src/platform/windows/ffi/bindings.rs"))
        .filter_file(tool.join("filters.txt"))
        .sys()
        .write();
}
