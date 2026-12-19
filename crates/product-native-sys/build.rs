use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn emit_rerun_headers_in_dir(dir: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            emit_rerun_headers_in_dir(&path);
        } else if path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| matches!(ext, "h" | "hh" | "hpp" | "inc"))
            .unwrap_or(false)
        {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn target_tool(prefix: &str, target: &str, fallback: &str) -> String {
    let variable = format!("{}_{}", prefix, target.replace('-', "_"));
    env::var(variable)
        .or_else(|_| env::var(prefix))
        .unwrap_or_else(|_| fallback.to_owned())
}

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let fixture_source = manifest_dir
        .join("..")
        .join("..")
        .join("tests")
        .join("host")
        .join("fixtures")
        .join("sakamoto_product_host_fixture_abi.c");

    let vapi_include = env::var_os("SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR");
    let generated_include = env::var_os("SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR").map(PathBuf::from);
    let require_vapi = env::var_os("SAKAMOTO_PRODUCT_VAPI_REQUIRED")
        .map(|value| value == "1")
        .unwrap_or(false);
    let use_vapi = vapi_include.is_some() && generated_include.is_some();
    println!("cargo:rustc-check-cfg=cfg(product_vapi)");
    if use_vapi {
        println!("cargo:mode=vapi");
        println!("cargo:rustc-cfg=product_vapi");
    } else {
        println!("cargo:mode=fixture");
    }
    if vapi_include.is_some() != generated_include.is_some() {
        panic!("SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR and SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR must be supplied together");
    }
    if require_vapi && !use_vapi {
        panic!("the production Host artifact requires generated VAPI headers; set both SAKAMOTO_PRODUCT_VAPI_* directories");
    }
    let source = if use_vapi {
        manifest_dir
            .join("..")
            .join("..")
            .join("src")
            .join("product")
            .join("native")
            .join("sakamoto_product_vapi.c")
    } else {
        fixture_source
    };
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_GENERATED_DIR");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_REQUIRED");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_CC_WRAPPER");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_AR_WRAPPER");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_PATCH_WRAPPER");

    let include_dir = manifest_dir
        .join("..")
        .join("..")
        .join("src")
        .join("product")
        .join("include");
    let native_dir = include_dir.with_file_name("native");
    // A persistent target directory must observe every individual C source and
    // header file, not merely the parent directory's mtime (which does not
    // change on in-place edits to existing headers).
    emit_rerun_headers_in_dir(&include_dir);
    emit_rerun_headers_in_dir(&native_dir);
    if !use_vapi {
        let vapi_c = native_dir.join("sakamoto_product_vapi.c");
        if vapi_c.exists() {
            println!("cargo:rerun-if-changed={}", vapi_c.display());
        }
    }
    let obs_transport_c = native_dir.join("product_observation_transport.c");
    if obs_transport_c.exists() {
        println!("cargo:rerun-if-changed={}", obs_transport_c.display());
    }
    let dns_route_h = include_dir
        .with_file_name("core")
        .join("dns")
        .join("product_dns_route.h");
    if dns_route_h.exists() {
        println!("cargo:rerun-if-changed={}", dns_route_h.display());
    }
    let product_text_h = include_dir
        .with_file_name("core")
        .join("recognition")
        .join("product_text.h");
    if product_text_h.exists() {
        println!("cargo:rerun-if-changed={}", product_text_h.display());
    }
    if let Some(directory) = &vapi_include {
        let vapi_inc_path = PathBuf::from(directory);
        println!("cargo:rerun-if-changed={}", vapi_inc_path.display());
        let vapi_sub = vapi_inc_path.join("vapi");
        if vapi_sub.is_dir() {
            emit_rerun_headers_in_dir(&vapi_sub);
        }
    }
    if let Some(directory) = &generated_include {
        emit_rerun_headers_in_dir(directory);
    }
    let library_name = if use_vapi {
        "sakamoto_product_vapi_abi"
    } else {
        "sakamoto_product_host_fixture_abi"
    };
    let object = out_dir.join(format!("{library_name}.o"));
    let library = out_dir.join(format!("lib{library_name}.a"));
    let target = env::var("TARGET").unwrap_or_default();
    for prefix in ["CC", "AR"] {
        println!("cargo:rerun-if-env-changed={prefix}");
        println!(
            "cargo:rerun-if-env-changed={}_{}",
            prefix,
            target.replace('-', "_")
        );
    }
    // Keep contract instrumentation local to these commands. Changing CC/AR
    // for Cargo also invalidates unrelated native builds (e.g. bundled SQLite).
    let compiler_name = env::var_os("SAKAMOTO_PRODUCT_VAPI_CC_WRAPPER")
        .unwrap_or_else(|| target_tool("CC", &target, "cc").into());
    let mut compiler = Command::new(&compiler_name);
    compiler
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fno-strict-aliasing",
            "-fPIC",
        ])
        .arg("-I")
        .arg(&include_dir);
    if use_vapi {
        compiler.arg("-I").arg(vapi_include.as_ref().unwrap());
        compiler.arg("-I").arg(generated_include.as_ref().unwrap());
        if generated_include
            .as_ref()
            .unwrap()
            .file_name()
            .map(|name| name == "vapi")
            .unwrap_or(false)
        {
            if let Some(parent) = generated_include.as_ref().unwrap().parent() {
                compiler.arg("-I").arg(parent);
            }
        }
        if target.ends_with("-android") {
            // Generated VAPI uses BSD endian spellings. Android's sysroot
            // keeps them in sys/endian.h.
            compiler.args(["-include", "sys/endian.h"]);
        } else {
            // glibc hides htobe*/be*toh under strict C11 unless its default
            // feature set is requested explicitly.
            compiler.arg("-D_DEFAULT_SOURCE=1");
        }
    } else {
        println!(
            "cargo:rerun-if-changed={}",
            source.with_file_name("product_wire.h").display()
        );
        compiler.arg("-I").arg(&native_dir).arg("-DSAKAMOTO_PRODUCT_HOST_FIXTURE=1");
    }
    let status = compiler
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .expect("failed to invoke the C compiler for the product ABI");
    assert!(status.success(), "product ABI C compilation failed");

    let observation_object = out_dir.join("product_observation_transport.o");
    if use_vapi {
        let observation_source = source
            .parent()
            .unwrap()
            .join("product_observation_transport.c");
        let mut command = Command::new(&compiler_name);
        command
            .args([
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fno-strict-aliasing",
                "-fPIC",
            ])
            .arg("-I")
            .arg(&include_dir)
            .arg("-I")
            .arg(vapi_include.as_ref().unwrap());
        if target.ends_with("-android") {
            command.args(["-include", "sys/endian.h"]);
        }
        let status = command
            .arg("-c")
            .arg(&observation_source)
            .arg("-o")
            .arg(&observation_object)
            .status()
            .expect("observation C transport compiler");
        assert!(
            status.success(),
            "observation C transport compilation failed"
        );
    }
    let vapi_object = out_dir.join("product_vapi_client.o");
    println!("cargo:rerun-if-env-changed=SAKAMOTO_PRODUCT_VAPI_SOURCE");
    if use_vapi {
        let input = PathBuf::from(env::var_os("SAKAMOTO_PRODUCT_VAPI_SOURCE")
            .expect("generated VAPI requires the pinned vapi.c (SAKAMOTO_PRODUCT_VAPI_SOURCE)"));
        let patch = include_dir.with_file_name("vpp").join("product-vapi-uds.patch");
        let patched = out_dir.join("vapi.c");
        println!("cargo:rerun-if-changed={}", input.display());
        println!("cargo:rerun-if-changed={}", patch.display());
        if patched.exists() {
            std::fs::remove_file(&patched).expect("replace previous Product VAPI source");
        }
        let patch_tool = env::var_os("SAKAMOTO_PRODUCT_VAPI_PATCH_WRAPPER")
            .unwrap_or_else(|| "patch".into());
        let status = Command::new(patch_tool)
            .args(["--batch", "--forward", "--fuzz=0", "-o"])
            .arg(&patched)
            .arg(&input)
            .arg(&patch)
            .status()
            .expect("apply checked-in Product VAPI socket patch");
        assert!(status.success(), "VAPI socket patch does not match pinned source");

        let generated = generated_include.as_ref().unwrap();
        let generated_root = if generated.ends_with("vapi") {
            generated.parent().unwrap()
        } else {
            generated
        };
        let mut command = Command::new(&compiler_name);
        command.args(["-std=gnu11", "-O2", "-fPIC", "-fvisibility=hidden"])
            .arg("-I").arg(vapi_include.as_ref().unwrap())
            .arg("-I").arg(generated_root);
        if target.ends_with("-android") {
            command.args(["-include", "sys/endian.h"]);
        }
        let status = command.arg("-c").arg(&patched).arg("-o").arg(&vapi_object)
            .status().expect("compile private Product VAPI client");
        assert!(status.success(), "private Product VAPI compilation failed");
    }
    let archiver_name = env::var_os("SAKAMOTO_PRODUCT_VAPI_AR_WRAPPER")
        .unwrap_or_else(|| target_tool("AR", &target, "ar").into());
    let status = Command::new(&archiver_name)
        .args(["crus"])
        .arg(&library)
        .arg(&object)
        .status()
        .expect("failed to invoke ar for the product ABI");
    assert!(status.success(), "product ABI archive failed");
    if use_vapi {
        assert!(Command::new(&archiver_name)
            .args(["rus"])
            .arg(&library)
            .arg(&observation_object)
            .arg(&vapi_object)
            .status()
            .expect("observation archive")
            .success());
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static={library_name}");
    if use_vapi {
        if let Some(vapi_library) = env::var_os("SAKAMOTO_PRODUCT_VAPI_LIBRARY_DIR") {
            println!(
                "cargo:rustc-link-search=native={}",
                PathBuf::from(vapi_library).display()
            );
        }
        println!("cargo:rustc-link-lib=dylib=vlibmemoryclient");
        println!("cargo:rustc-link-lib=dylib=vlibapi");
        println!("cargo:rustc-link-lib=dylib=svm");
        println!("cargo:rustc-link-lib=dylib=vppinfra");
        if target.ends_with("-android") {
            // Android exposes pthread and realtime primitives from libc; the
            // standalone libpthread/lib rt names used by glibc do not exist
            // in the NDK sysroot.
            println!("cargo:rustc-link-lib=dl");
            println!("cargo:rustc-link-lib=m");
        } else {
            println!("cargo:rustc-link-lib=pthread");
            println!("cargo:rustc-link-lib=dl");
            println!("cargo:rustc-link-lib=rt");
            println!("cargo:rustc-link-lib=m");
        }
    }
}
