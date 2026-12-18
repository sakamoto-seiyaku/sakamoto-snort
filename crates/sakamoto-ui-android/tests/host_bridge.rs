// The cdylib is Android-only. Exercise the same dispatch tests without a VM.
#![cfg(not(target_os = "android"))]

#[path = "../src/host_bridge.rs"]
mod host_bridge;
