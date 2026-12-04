# Sakamoto Snort

Local-endpoint personal firewall for **Linux and Android**. Current mainline code delivers the shared **VPP-native C packet dataplane**, the **Rust local control and bounded SQLite observation layer**, the Android foreground **RuntimeService** with its validation UI (`DebugControlActivity`), and a qualified Linux NFQUEUE foundation; the selected target architecture adds a cross-platform native **`NSH` (Native Shell)** UI and a Linux `systemd` service decoupled from the UI ([ADR-0002](docs/adr/0002-arch-nsh-ui-and-service-boundary.md)).

The former Snort C++ implementation and compatibility paths were permanently removed ([ADR-0001](docs/adr/0001-arch-vpp-c-datapath-no-cpp.md)); do not restore them or import throwaway POC source into the product.

## Entry Points

- [Agent & engineering rules](AGENTS.md): execution boundaries, build-cache discipline, and skill routing.
- [Domain glossary](GLOSSARY.md): canonical project vocabulary and terms to avoid using for each concept.
- [Architecture Decision Records](docs/adr/): accepted `0001–0008` baseline decisions across architecture, control, datapath, DNS, and platform layers.
- [Product constraints](docs/product/PRODUCT_CONSTRAINTS.md) and [product overview](docs/product/README.md): durable product principles and protection-mode boundaries.
- [Current mainline map](docs/current/README.md): implemented capabilities, source responsibilities, runtime defaults, and qualified evidence.
- [Documentation map](docs/README.md), [typed interfaces](docs/INTERFACE_SPECIFICATION.md), [tests](tests/README.md), [tooling](docs/tooling/README.md), and [Android device wrapper](dev/README.md).

Open work, `/to-spec` build specifications, and acceptance tracking live in Plane (`SAKAMOTO`)—see [issue tracker guide](docs/agents/issue-tracker.md).
