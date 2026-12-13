fn main() {
    // Windows defaults to a 1 MiB executable stack. Debug builds include
    // large fixed-size post-quantum signing buffers on the main thread.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let flag = if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            "/STACK:16777216"
        } else {
            "-Wl,--stack,16777216"
        };
        println!("cargo:rustc-link-arg-bin=immune-rail={flag}");
    }
}
