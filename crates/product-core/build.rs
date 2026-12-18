fn main() {
    println!("cargo:rustc-check-cfg=cfg(product_vapi)");
    let mode = std::env::var("DEP_SAKAMOTO_PRODUCT_NATIVE_MODE")
        .expect("product-native-sys must provide its build mode");
    match mode.as_str() {
        "fixture" => {}
        "vapi" => println!("cargo:rustc-cfg=product_vapi"),
        _ => panic!("unexpected product-native-sys mode: {mode}"),
    }
}
