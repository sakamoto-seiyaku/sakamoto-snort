# Historical device qualification scripts

SAKAMOTO-342 moved one-off collectors and verifiers here from `tests/device/`
at baseline `77ff80e3`. The `android/` directory holds their companion
source-shape checks, formerly in `tests/android/`. Script contents are unchanged
and executable bits have been removed. Original paths and prerequisites in the
scripts describe their dated runs; this is not a runnable suite.

The older IP/Neper sources had already moved to the
[IP archive](../device/ip/). Any ignored records or binaries in the former local
`tests/device/ip/` directory are not source or test inputs.

Use the [core regression runner](../../README.md) for current testing. Device
modules still imported by active tests and independent evidence verifiers remain
under `tests/device/`. The S221 and S223 verifiers read the archived collectors
to check source hashes; they do not execute them.

SAKAMOTO-343 Phase 1a also archived the retired policy writers under
[`helpers/`](helpers/), their [build recipes](build/), and the [Host policy
contracts](host/), plus the S203 and S231 collectors that require the retired
control API. Use the source revision recorded with that evidence to reproduce
those runs. Retained raw-evidence verifiers still check the original artifacts
and assertions.

SAKAMOTO-343 Phase 1b-2 archived the S187 worker-placement collector and
the S220, S235, S242, and S303 Android collectors that depend on retired
on-device evidence files. For the current Android lifecycle, use the
[profile lifecycle matrix](../../device/s70-profile-lifecycle-matrix.sh).
The historical source-hash verifiers still read the original collectors here.
