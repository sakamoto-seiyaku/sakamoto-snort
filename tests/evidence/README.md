# Product evidence chain (S244)

This validator accepts only the implemented Root / IPv4 UDP / single-lane owner-local scope. It distinguishes real `NFQ_CAPTURED` from `GRAPH_INJECTED` and Host evidence; neither of the latter can satisfy the wire claim. It does not certify VPN or HEV/lwIP.

The builder records the current product source set (including untracked source and deleted-file markers), commit, dirty diff, an immutable source snapshot, before/after source equality, clean VPP stage identity, build logs and APK/native hashes. A request created after the build fixes the expected run, device, origin and scope. Verification compares the installed APK and all native entries, running artifact/revision, fresh per-case nonces, generation/packet IDs, exact actual VLIB node counters and order, policy/verdict/endpoint outcomes, native buffer conservation and clean stop/restart. Missing or contradictory facts are HOLD.

The S203 collector is [archived](../archive/device-legacy-202612/s203-root-graph.py):
its device commands depend on the retired authoring API. Produce new Product
evidence with the [core regression runner](../README.md); the S244 checker and
negative witnesses remain scoped to their original evidence and source lineage.

`test_product_chain_negatives.py REQUEST --output NEW_DIRECTORY` preserves the positive run and makes separately labelled local corruptions. Its old-run case uses a preceding same-APK run named `pixel` next to the accepted `pixel-b`; the other cases clone the accepted run. It asserts the expected semantic rejection, not merely a nonzero exit.

A PASS is source-scoped. After product source changes, the old request must fail the current-source check. Use its recorded source snapshot to recheck the original evidence. Future protocol, metadata-injection, completion or HEV/lwIP slices must extend the relevant semantic verifier and explicitly label their own input source. The existing checker must not be loosened to accept a broader claim.
