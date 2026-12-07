# Historical S174/S175 Host VPP fixture runners

These four scripts were archived from `tests/host/` at baseline `bfd2daeb` with
their contents unchanged and executable bits removed:

- `s174-product-vpp-graph-contract.sh`
- `s175-product-vpp-fragment-reassembly-contract.sh`
- `s175-product-vpp-graph-congestion-contract.sh`
- `s175-product-vpp-teardown-generation-contract.sh`

## Why they are retired

Each script drives a live Host VPP process via legacy Host-only fixture CLI
commands (`product packet-graph run-fixture`, `run-fragment-fixture`,
`run-congestion-fixture`, and `run-lifecycle-fixture`) that required building
`product_core_plugin.so` with `SAKAMOTO_PRODUCT_HOST_EVIDENCE=ON`. That build
mode is hard-rejected on the pinned VPP mainline after upstream reassembly
interface removal, and none of these four scripts are registered in root CMake
or active regression runners.

## Active coverage

Use [tests/README.md](../../README.md) and [tests/host/README.md](../../host/README.md)
for active tests. Standalone kernel/policy/fragment/batch coverage remains wired
in root CMake (`sakamoto-s174-product-packet-kernel-contract`,
`sakamoto-s175-product-packet-kernel-contract`,
`sakamoto-product-policy-batch-test`, `sakamoto-product-external-batch-test`,
and `sakamoto-product-vpp-contract`).
