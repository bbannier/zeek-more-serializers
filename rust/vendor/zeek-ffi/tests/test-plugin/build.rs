use cargo_emit::rustc_link_arg;

fn main() {
    // Allow underlinking since symbols from Zeek are only resolved when a plugin is loaded into Zeek.
    let target = std::env::var("CARGO_CFG_TARGET_OS").expect("no target OS selected");
    match target.as_str() {
        "macos" => {
            rustc_link_arg!("-Wl,-undefined,dynamic_lookup");
        }
        "linux" => {
            rustc_link_arg!("-Wl,--allow-shlib-undefined");
        }
        _ => panic!("unsupported target {target}"),
    }
}
