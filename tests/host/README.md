# Host tests

Run `tests/run-core-regression.sh --host` at the repository root for the default gate.
The [scheduler](gate/scheduler.py) checks the [inventory](gate/inventory.toml)
against root and HEV CTest registrations. It also schedules Rust, Python, Shell,
architecture and Android Debug/RC Java checks. Use the [tooling guide](../../docs/tooling/README.md)
for individual build commands.

- The [11-crate workspace](../../Cargo.toml) shares the root [Cargo.lock](../../Cargo.lock).
  Rust tests follow their owning crates: `product-host` for `control_socket`,
  `product-store` for `observation_retention`, and `product-e2e` for headless integration.
  Unix-socket tests require a host environment that permits socket creation.
- [ProductSources.cmake](../../src/product/cmake/ProductSources.cmake) maps production
  code across `core`, `runtime`, `adapters`, `bridge`, `native`, `vpp` and `include`.
  The packet-free ABI fixture is Host-only.
- The root `sakamoto-host-gate` target depends on `sakamoto-host-fixtures`.
  [Build-time generators](fixture-build/) prepare the native variants before
  [test helpers](fixtures/) select them from `build-output/host-tests/fixtures`.
  Rebuild the affected target after changing a source or generator; ordinary
  Python tests do not compile replacements.
- [Android contracts](../android/) check platform boundaries. Product qualification
  uses [evidence verifiers](../evidence/) and the [testing map](../../docs/testing/README.md).

Keep dated failures intact when updating an obsolete contract. New results must
state the current test set and must not relabel the foundation report's 35/40
Host observation as a pass.

`product_l4_match_evidence_test.py` compares the prebuilt
`sakamoto-fixture-l4-match-evidence-as` projection, hashing, recording and
association functions against an independent byte oracle.
It checks key compatibility, sticky Match/NoMatch behavior, final publication
order and duplicate-work bounds under ASan/UBSan. For a targeted run:

```sh
cmake --build build-output/host-tests --target sakamoto-fixture-l4-match-evidence-as
ctest --test-dir build-output/host-tests -R '^sakamoto-product-l4-match-evidence-test$' --output-on-failure
```

Host timing and Android native
compilation have their own scoped [evidence](../../docs/testing/2026-10-11_ROOT_WHOLE_PATH_BATCH_EXPERIMENT.md#匹配证据计算复用--2026-10-13);
they do not establish whole-device CPU savings.

`product_root_defaults_test.py` exercises actual Root adapter and shared graph
startup: 128+8 preallocated receive buffers, 16-read callbacks, socket request and
capped readback, failures before listener registration, Root and VPN
48 packet credits and restart reset of diagnostics. Run the registered CTest
`sakamoto-product-root-defaults-test`; related pending/capacity checks retain
ASan/UBSan with no-PIE Host fixtures. The corresponding
[default adoption record](../../docs/testing/2026-10-13_ROOT_COMPOSITE_DEFAULTS.md)
separates startup correctness from complete policy throughput.

`product_vpn_capture_batch_test.py` executes actual VPN generation startup and
the TUN READY callback in both TCP experiment compile modes. Startup selects
read submission threshold64 and callback budget64 independently of that
experiment; an empty graph accepts explicit limits1..64, and a new generation
resets the limit to64. Partial EAGAIN/EINTR/EOF/error/capacity exits publish
ready original buffer indexes, with exactly-once rejection reclamation.

`product_http_policy_integration_test.py` runs source-linked production target
batching/projection with the real FlowRuntime, HTTP/SOCKS parsers, domain table,
matcher and policy cache. Only VPP buffers/owner placement are controlled. Run
CTest `sakamoto-product-http-policy-integration-test` in the existing Host tree;
it uses that tree's batch compile mode and persistent libraries. Cases cover a
sixth-head denial, split/retransmitted HTTP heads, unavailable targets after a
framing stop, retained denial and policy-revision release/rejection, and SOCKS4a/5
targets. Four prebuilt negative variants must fail their specific verdict
assertions (missing batch continuation, stale target, missing denial retention
and Root orphan retransmission)
before the unchanged production path passes. These are Host cooperation checks,
not native graph scheduling, Root/VPN I/O or Android qualification.
