# Sakamoto Snort

Local-endpoint personal firewall for **Linux and Android**. Current mainline code delivers the shared **VPP-native C `VPP Packet Runtime`**, the **Rust `Local Product Backend` and bounded SQLite `Activity Store`**, decoupled pure-Rust native **`NSH` 4-Tab `Product UI`** on both platforms ([ADR-0002](docs/adr/0002-arch-nsh-ui-and-service-boundary.md)), the Android foreground **RuntimeService** (`root` NFQUEUE + `vpn` TUN), and the Linux **`systemd` (`sakamoto-control.service`) + NFQUEUE `Linux Host Firewall`** packaged as Debian 13 & Ubuntu 26.04 `.deb` releases.

The former Snort C++ implementation and compatibility paths were permanently removed ([ADR-0001](docs/adr/0001-arch-vpp-c-datapath-no-cpp.md)); do not restore them or import throwaway POC source into the product.

## Entry Points

- [Agent & engineering rules](AGENTS.md): execution boundaries, build-cache discipline, and skill routing.
- [Domain glossary](GLOSSARY.md): canonical project vocabulary and terms to avoid using for each concept.
- [Architecture Decision Records](docs/adr/): accepted `0001–0014` baseline decisions across architecture, control, datapath, DNS, and platform layers.
- [Product constraints](docs/product/PRODUCT_CONSTRAINTS.md) and [product overview](docs/product/README.md): durable product principles and protection-mode boundaries.
- [Current mainline map](docs/current/README.md): implemented capabilities, source responsibilities, runtime defaults, and qualified evidence.
- [V1 Preview Release Notes](docs/release/RELEASE_NOTES_v0.1.0-preview.md) and [S339 V1 Joint Acceptance Report](docs/testing/2026-12-05_S339_V1_JOINT_ACCEPTANCE.md): cross-platform `v0.1.0-preview` deliverables, checksums, qualification evidence, and explicit limits.
- [Documentation map](docs/README.md), [typed interfaces](docs/INTERFACE_SPECIFICATION.md), [tests](tests/README.md), [tooling](docs/tooling/README.md), and [Android device wrapper](dev/README.md).

Open work, `/to-spec` build specifications, and acceptance tracking live in Cartographer (`SKM` team)—see [issue tracker guide](docs/agents/issue-tracker.md).
