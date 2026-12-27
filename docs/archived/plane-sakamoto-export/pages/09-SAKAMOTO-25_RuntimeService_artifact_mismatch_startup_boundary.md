# SAKAMOTO-25 RuntimeService artifact mismatch startup boundary

- Plane Page ID: `c864d29c-3d75-41bb-a858-350fc24e8842`
- Created: `2026-07-19T12:29:53.827105+08:00`
- Updated: `2026-07-19T12:29:53.827122+08:00`

---

# SAKAMOTO-25 RuntimeService artifact mismatch startup boundary

## Result

POC complete on Pixel 6a / Android 16 / arm64-v8a. Formal run:

`experiments/vpp-nfq-poc/results/sakamoto-25-runtime-artifact-mismatch-20260719-122659/`

- Wrong ABI (`/bin/true`): HELLO gate timeout; no root daemon, control socket, or NFQUEUE hook.
- Same ABI with altered non-empty build ID: HELLO and RuntimeService start passed; stop left no residue. Current gate accepts this and remains HOLD for expected artifact identity/hash binding.
- HELLO protocol changed from `control-vnext` to `control-xnext`: repeated `hello_result=fail reason=contract_mismatch`, final startup failure, no residue.
- Valid artifact recovery: start/stop passed; no daemon, control socket, or NFQUEUE hook.

## Evidence

- Normal daemon SHA-256: `0414a2d6a3ea3876c8a5abe28f4280351440f3943813ae0dbf418f7f46537e55`
- Altered identity daemon SHA-256: `41a602add83cd9d96e09238d61de7386b4c7a637c1be9d9b318f0ef808111c1c`
- Contract mismatch daemon SHA-256: `b590d50a4d76e8598b8b432a6dcd1c561e115cf5348100dbe86f17aa71a74af9`
- Normal HELLO build ID: `ndk-r29-455b61c8a573`
- Altered HELLO build ID: `ndk-r29-f55b61c8a573`

The first protocol mutation also changed the abstract socket name and produced only `Connection refused`; that harness run is preserved at `20260719-122444`. The corrected mutation targets protocol-string offset `15321` only.

## Technical conclusion

Current gate rejects wrong ABI and protocol contract mismatches and cleans observed runtime residue. It does not bind the returned build ID to the expected artifact, compare a hash, or verify a signature. Do not treat HELLO pass as release artifact identity verification.

