# Retired Activity channel checks

S332 preserved these scripts byte for byte when retiring their current entrypoints.
They depend on missing native Activity fields, retired stage-owned policy commands,
or static Java models. They are historical, non-runnable material; relative paths
retain their original meaning. The former entrypoints returned 77 at S332;
SAKAMOTO-342 removed those stubs. The archived scripts are unchanged.

Valid lifecycle, rules and diagnostics checks remain in
`tests/android/android-runtime-contract-test.sh`. Current query data and normal
Root/VPN lifecycle/UI checks use `tests/device/s332-debug-query.py`, the shared
Rust query tests and the dated S330/S331/S61/S332 evidence records. These checks
do not requalify historical release/performance claims.
