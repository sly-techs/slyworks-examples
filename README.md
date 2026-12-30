# slyworks-examples

Small, self-contained example programs for the Sly Techs native SDK. The
27 examples in `c/` each have a C++ counterpart in `cpp/`, and `cpp/` also has
the C++-only examples `ex810_sim_assign_hash_lcore` and
`ex811_sim_transmit_ports`, so the repository builds
56 example programs.

The examples are numbered in bands of the `800`-`899` range, which leaves room
to add more examples inside each group:

| Band | Group |
| --- | --- |
| `800`-`819` | Core and SIM |
| `820`-`839` | Protocols and dissection |
| `840`-`859` | PCAP |
| `860`-`869` | DPDK |
| `870`-`879` | Napatech |
| `880`-`889` | Future backends |
| `890`-`899` | Multi-backend and end-to-end |

Examples `ex801`-`ex811` and the protocol examples `ex820`-`ex824` use the
simulation backend (SimWorks). `ex890_net_scope_bridge` bridges DpdkWorks and
SimWorks through a shared NetScope. Examples `ex840`-`ex847` use the libpcap /
Npcap backend (PcapWorks). Examples `ex860`-`ex862` use the DPDK backend
(DpdkWorks), running unprivileged against a virtual `net_ring0` device by
default and supporting `--live` for hardware PCI ports. Examples
`ex870`-`ex872` use the Napatech backend (NapatechWorks) and need Napatech
hardware. The Napatech examples run only where Napatech hardware is configured,
and the live capture example `ex843_pcap_live_to_dump` runs only where live
capture is permitted. None of the default runs needs network hardware.

## Status

This repository is part of the Sly Techs native SDK release **0.6.0**. All SDK
libraries share this lockstep version. The examples are built against the installed SDK libraries of the same version. The libraries are written in C11 and C++20
and build with CMake 3.25 or newer. The API is in alpha and may still change before 1.0.0.

## Examples

The examples follow the `PacketRuntime` model: channels are created on the session
before a service is built, bound to the service with `assign_to()`, and activated by
`apply()`. Services have no `start()`; they are stopped through the session API
(`shutdown()`, `shutdown_after()`, `await_terminated()`).

| Example | Description |
| --- | --- |
| `ex801_basic_capture` | Opens SimWorks, creates a VirtualPort, sends sample Ethernet/IPv4/TCP frames into it, reads them on the calling thread with a `PacketIterator`, and prints the dissected Ethernet, IPv4, TCP and payload fields. |
| `ex802_packet_text_format` | Captures Ethernet/IPv4/TCP and UDP frames, renders packets as text in the `tshark -V` style at the SUMMARY, HIGH and DEBUG detail levels, and shows frame timing with `FrameTimingTracker` at DEBUG. |
| `ex803_transmit_loopback` | Creates one RX+TX VirtualPort, fills writable buffers through a `Transmit` service, and receives and verifies the frames with a `Capture` service on the same port. |
| `ex804_forward` | Connects two VirtualPorts with a `Forward` service, decrements the IPv4 TTL and recomputes the checksum in a worker task, and checks the forwarded frames. |
| `ex805_tasks_and_sessions` | Coordinates `TaskExecutor`, `TaskGroup`, `PacketChannel` and `TokenChannel` workers, prints the live session tree, and shuts the hierarchy down with `shutdown_after()`. |
| `ex806_protocol_channel` | Implements a custom `Processor` and shows that a `PacketChannel` runs `process_packet` while a `ProtocolChannel` runs `process_protocol` and delivers `ProtocolArtifact` results. |
| `ex807_packet_descriptors` | Attaches a TYPE2 descriptor to a captured packet, sets its length and timestamp, records headers with `add_header()`, binds header and payload views, and sets the transmit routing fields. |
| `ex810_sim_assign_hash_lcore` | C++ only. Distributes traffic from one SIM port with 5 RX queues across a group of 5 `PacketChannel`s using two priority-ordered `Assign` rules: TCP packets are spread across the first 4 channels with a symmetric `HashPolicy`, and every remaining packet goes to the 5th channel. The `Capture` pins its 5 workers to lcores 1..5 with `lcore_range()`. |
| `ex811_sim_transmit_ports` | C++ only. Binds one SIM `Transmit` to a TX channel with TX port 0 as the default route and a finite ring of 64 pre-allocated TYPE2 entries of 256 bytes, generates 25 Ethernet/IPv4/UDP frames, routes 10 to `sim0` (port 0) and 10 to `sim1` (port 1) with `set_tx_port()`, marks 5 with `set_tx_ignore(true)` so they are recycled without transmitting, and counts the frames captured by one `Capture` on each port. |
| `ex820_manual_dissection` | Captures with lightweight TYPE1 descriptors (dissector disabled), then dissects selected packets manually with the registered `tcpip` dissector. |
| `ex821_protocol_stack_modes` | Configures Capture and Forward with the four packet-processing modes: a stateless stack pipeline, a fast dissector pipeline, a direct `PacketDissector`, and a custom `PacketProcessor`. |
| `ex822_scope_registry_and_selector` | Configures dissection once at the `NetScope` level: enables or disables protocol packs in the scope registry and creates protocol selectors. |
| `ex823_dispatch_tables_and_resolver` | Changes how TCP and UDP payloads are dispatched with a `PortTable` and a dispatch resolver on a `ProtocolStack` blueprint. |
| `ex824_token_channel_filtering` | Selects protocol tokens at three levels with `enable_tokens()`: the `TokenChannel`, its endpoints, and the `Capture` operation. |
| `ex840_pcap_devices_and_dump` | Lists host capture devices, and writes synthetic frames to a temporary `.pcap` file with `PcapDump`. |
| `ex841_pcap_offline_capture` | Writes a temporary `.pcap` file, opens it as a read-only offline port, reads every packet to the end of the file, and inspects native and portable descriptors. |
| `ex842_pcap_offline_protocol_stack` | Reads TCP, DNS, HTTP and TLS frames from an offline `.pcap` file through a full `ProtocolStack` feeding a `PacketChannel` and a `TokenChannel`. |
| `ex843_pcap_live_to_dump` | Captures live traffic on a host interface with PcapWorks and writes it to a `.pcap` file with `PcapDump`. |
| `ex844_pcap_port_filter` | Lists PcapWorks ports as `PortInfo` values with their link-layer type names and selects ports with the `PortFilter` DSL. |
| `ex845_pcap_offline_bpf_and_dlt` | Reads an offline `.pcap` file with the detected link-layer type, with a `PcapDatalink` override, with a portable `PacketFilter`, and with a native BPF filter. |
| `ex846_pcap_offline_tokens_and_artifacts` | Reads an offline `.pcap` file in one `ProtocolStack` pass that feeds a `PacketChannel`, a `ProtocolChannel` of artifacts, and a `TokenChannel`. |
| `ex847_pcap_offline_to_dump_rewrite` | Reads an offline `.pcap` file through a `PacketProcessor` that keeps only TCP packets, writes them to a new `.pcap` file with `PcapDump`, and verifies the result. |
| `ex860_dpdk_ports` | Lists DPDK ports (`net_ring0` by default, or live PCI ports with `--live`) using `PortInfo` accessors. |
| `ex861_dpdk_capture_loopback` | Transmits synthetic Ethernet/IPv4/UDP frames into `net_ring0` and captures them back zero-copy as DPDK mbufs through a `Capture` and `PacketIterator`. |
| `ex862_dpdk_live_capture` | Captures and dissects IPv4/UDP frames on DPDK ports (`net_ring0` by default; with `--live`, starts capture on all live PCI ports, waits for link-up, prints refreshed link state, and reports per-port RX counts). |
| `ex870_napatech_ports` | Lists all Napatech ports with their link state, speed, MTU and link-layer type. |
| `ex871_napatech_loopback` | Transmits a small batch of Ethernet/IPv4/UDP frames built with `WireFrames::udp()` on a Napatech port (`nt0` by default) and receives, dissects and prints them on the looped port (`nt4` by default). Usage: [tx-port] [rx-port]. |
| `ex872_napatech_live_capture` | Captures and dissects live IPv4/UDP/TCP frames on a Napatech port (`nt4` by default) and prints each frame. Usage: [port] [count]. |
| `ex890_net_scope_bridge` | Bridges DpdkWorks and SimWorks through two VirtualPorts on one shared `NetScope` and `TaskExecutor`, and shuts both backends down with `scope.shutdown()`. |

## Build

The examples are a standalone consumer of an installed SDK. They need CMake 3.25 or
newer and the installed packages of `slypack-common`, `slypack-protocol-core`,
`slypack-protocol-tcpip`, `slypack-protocol-infra`, `slypack-protocol-web`,
`slyworks-core`, `slyworks-backend-sim`, `slyworks-backend-pcap`,
`slyworks-backend-dpdk` and `slyworks-backend-napatech`. Point `CMAKE_PREFIX_PATH` at the install prefix that
contains them:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/path/to/install/prefix
cmake --build build
```

## Run

Run every example through ctest. Each example checks its own results and exits with 0
on success:

```sh
ctest --test-dir build --output-on-failure
```

Or run one example directly:

```sh
./build/c_ex801_basic_capture
./build/cpp_ex802_packet_text_format
```

## Java Examples

The `java/` directory is one Maven project with Java examples for the
`slyworks-java-bindings` repository, covering all 29 C++ examples (`ex801`-`ex890`). They use the same numbers and names as the C++ examples.
It builds against the installed slyworks-java-bindings and slypack-java-bindings 0.6.0-SNAPSHOT
artifacts and needs Java 22 or newer. The examples use platform threads only.

| Example | C++ counterpart | Description |
| --- | --- | --- |
| `Ex801BasicCapture` | `ex801_basic_capture` | Opens SimWorks, creates a VirtualPort, sends sample Ethernet/IPv4/TCP frames into it, reads them on the calling thread with a `PacketIterator`, and prints the dissected Ethernet, IPv4, TCP and `Payload` fields. |
| `Ex802PacketTextFormat` | `ex802_packet_text_format` | Captures three frames with TYPE2 descriptors and renders them at SUMMARY, HIGH, and DEBUG detail levels using `TextRenderer`, `Contexts`, and `FrameTimingTracker`. |
| `Ex803TransmitLoopback` | `ex803_transmit_loopback` | Creates one RX+TX VirtualPort, fills writable buffers through a `Transmit` service, and receives the frames with a `Capture` service on the same port. |
| `Ex804Forward` | `ex804_forward` | Connects two VirtualPorts with a `Forward` service, decrements the IPv4 TTL in a worker task, and prints the forwarded frames. |
| `Ex805TasksAndSessions` | `ex805_tasks_and_sessions` | Demonstrates `TaskExecutor`, `TaskGroup`, `TokenChannel`, and live session tree rendering via `renderTree()`. |
| `Ex806ProtocolChannel` | `ex806_protocol_channel` | Demonstrates a custom `PacketProcessor` on a `PacketChannel` and a custom `ProtocolProcessor` emitting `ProtocolArtifact` summaries on a `ProtocolChannel`. |
| `Ex807PacketDescriptors` | `ex807_packet_descriptors` | Attaches a `Type2Descriptor` to a captured packet, records headers via `PacketDescriptor`, binds header and `Payload` views, rebuilds the header list, and sets TX routing fields. |
| `Ex810SimAssignHashLcore` | `ex810_sim_assign_hash_lcore` | Distributes 160 bidirectional TCP flows across 4 channels using a symmetric 5-tuple Toeplitz `HashPolicy` and routes non-TCP traffic to a 5th channel via `Assign` rules with worker lcore pinning. |
| `Ex811SimTransmitPorts` | `ex811_sim_transmit_ports` | Transmits 25 packets from one TX channel across two SIM ports using per-packet `setTxPort()` and `setTxIgnore()` descriptor fields. |
| `Ex820ManualDissection` | `ex820_manual_dissection` | Captures raw TYPE1 packets (dissector disabled), attaches a Type2Descriptor on demand, and dissects with the registered tcpip PacketDissector. |
| `Ex821ProtocolStackModes` | `ex821_protocol_stack_modes` | Runs all four packet-processing modes (stack fast=false/true, PacketDissector, custom PacketProcessor) on Capture and Forward. |
| `Ex822ScopeRegistryAndSelector` | `ex822_scope_registry_and_selector` | Configures a shared NetScope dissector registry, creates scope-unique ProtocolSelectors, and captures with TYPE3 selective dissection. |
| `Ex823DispatchTablesAndResolver` | `ex823_dispatch_tables_and_resolver` | Clones a PortTable to map UDP port 5300 to DNS and installs a per-subnet DispatchResolver on a ProtocolStack. |
| `Ex824TokenChannelFiltering` | `ex824_token_channel_filtering` | Demonstrates channel-, operation-, and endpoint-level protocol token filtering across three TokenChannel reader tasks. |
| `Ex840PcapDevicesAndDump` | `ex840_pcap_devices_and_dump` | Lists host libpcap devices through PcapWorks and writes synthetic Ethernet frames to a temporary .pcap file with PcapDump. |
| `Ex841PcapOfflineCapture` | `ex841_pcap_offline_capture` | Writes a temporary .pcap file and reads it back through an offline PcapWorks port until clean EOF. |
| `Ex842PcapOfflineProtocolStack` | `ex842_pcap_offline_protocol_stack` | Replays TCP, DNS, HTTP, and TLS frames from an offline .pcap file through a ProtocolStack into a PacketChannel and TokenChannel. |
| `Ex843PcapLiveToDump` | `ex843_pcap_live_to_dump` | Captures live traffic from a host libpcap interface and writes it to a .pcap file via PcapDump. |
| `Ex844PcapPortFilter` | `ex844_pcap_port_filter` | Lists PcapWorks ports and queries them with PortFilter predicates. |
| `Ex845PcapOfflineBpfAndDlt` | `ex845_pcap_offline_bpf_and_dlt` | Demonstrates offline DLT auto-detection, explicit DLT override, portable PacketFilter, and native per-capture BPF filtering. |
| `Ex846PcapOfflineTokensAndArtifacts` | `ex846_pcap_offline_tokens_and_artifacts` | Fans out an offline .pcap capture into a PacketChannel, a ProtocolChannel of custom artifacts, and a TokenChannel. |
| `Ex847PcapOfflineToDumpRewrite` | `ex847_pcap_offline_to_dump_rewrite` | Filters an offline .pcap file to TCP-only via a PacketProcessor, writes to a new PcapDump, and verifies the output. |
| `Ex860DpdkPorts` | `ex860_dpdk_ports` | Lists DPDK ports (virtual net_ring0 by default, or live PCI ports with --live). |
| `Ex861DpdkCaptureLoopback` | `ex861_dpdk_capture_loopback` | Transmits and recaptures UDP frames through a DPDK net_ring0 loopback device. |
| `Ex862DpdkLiveCapture` | `ex862_dpdk_live_capture` | Captures and dissects IPv4/UDP frames on DPDK ports (virtual net_ring0 by default, or --live). |
| `Ex870NapatechPorts` | `ex870_napatech_ports` | Lists Napatech SmartNIC ports with link state, speed, MTU, and MAC address. |
| `Ex871NapatechLoopback` | `ex871_napatech_loopback` | Transmits UDP frames on one Napatech port and receives and dissects them on a cabled peer port. |
| `Ex872NapatechLiveCapture` | `ex872_napatech_live_capture` | Captures and dissects live IPv4/UDP/TCP frames from a Napatech SmartNIC port. |
| `Ex890NetScopeBridge` | `ex890_net_scope_bridge` | Bridges DpdkWorks and SimWorks across two scope-owned VirtualPorts on one shared NetScope and TaskExecutor. |

`SimFrames` builds the same sample frames as the C++ `SimFrames` builders.

```sh
cd java
mvn compile
java --enable-native-access=ALL-UNNAMED -cp "target/classes:$(mvn -q dependency:build-classpath -Dmdep.outputFile=/dev/stdout)" \
    com.slytechs.slyworks.examples.Ex801BasicCapture
```

## Related Sly Techs SDK Repositories

| Repository | Contents |
| --- | --- |
| [slytechs-builds](https://github.com/sly-techs/slytechs-builds) | shared CMake modules, build driver and verification tools |
| [slypack-common](https://github.com/sly-techs/slypack-common) | version check, errors, memory segments, views, pools, sessions, text formatting and timestamps |
| [slypack-protocol-core](https://github.com/sly-techs/slypack-protocol-core) | packets, headers, descriptors, protocol identifiers, dissectors, protocol stacks and trackers |
| [slypack-protocol-tcpip](https://github.com/sly-techs/slypack-protocol-tcpip) | TCP/IP protocol pack: Ethernet, VLAN, ARP, MPLS, IPv4, IPv6, ICMP, TCP, UDP, IPsec and tunnels |
| [slypack-protocol-infra](https://github.com/sly-techs/slypack-protocol-infra) | infrastructure protocol pack: DNS, DHCP, NTP, BGP, OSPF, LLDP, STP, SNMP and Syslog |
| [slypack-protocol-web](https://github.com/sly-techs/slypack-protocol-web) | web protocol pack: HTTP/1.x, HTTP/2, TLS, WebSocket, QUIC and HTML |
| [slyworks-core](https://github.com/sly-techs/slyworks-core) | NetWorks sessions, captures, transmit, forward, channels, iterators, tasks and virtual ports |
| [slyworks-backend-sim](https://github.com/sly-techs/slyworks-backend-sim) | in-memory simulation backend (SimWorks) |
| [slyworks-backend-pcap](https://github.com/sly-techs/slyworks-backend-pcap) | libpcap / Npcap backend (PcapWorks) and PcapDump writer |
| [slyworks-backend-dpdk](https://github.com/sly-techs/slyworks-backend-dpdk) | DPDK backend (DpdkWorks) |
| slyworks-backend-napatech | the Napatech backend (NapatechWorks), available separately; supports Napatech SmartNIC adapters |

## Trademarks

Napatech and NTAPI are trademarks of Napatech A/S. Sly Technologies is not affiliated
with or endorsed by Napatech. The Napatech backend requires the NTAPI SDK and drivers,
obtained from Napatech.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Sly Technologies Inc
Author: Mark Bednarczyk
