//! Generates foreign-language bindings for `meshdrop-ffi`:
//! `cargo run -p uniffi-bindgen -- generate --library <libmeshdrop_ffi> --language kotlin --out-dir <dir>`.

fn main() {
    uniffi::uniffi_bindgen_main();
}
