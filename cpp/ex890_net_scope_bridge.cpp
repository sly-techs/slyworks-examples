/*
 * Sly Technologies SDK - example ex890: NetScope inter-backend VirtualPort bridge (C++)
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Overview
 * --------
 * Demonstrates a shared NetScope bridging DpdkWorks and SimWorks through two
 * VirtualPorts (vport0 and vport1) on one shared TaskExecutor:
 *   1) DpdkWorks Transmit allocates empty writable buffers on vport0.
 *   2) SimWorks Forward receives buffers from vport0, stamps Ethernet/IPv4/UDP
 *      frames with SimFrames::udp into Packet::data(), sets
 *      PacketDescriptor::set_length(len), and forwards them to vport1.
 *   3) DpdkWorks Capture on vport1 dissects and verifies length and payload.
 *   4) scope.shutdown() cascades cleanly across both backends and the executor.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example pairs DpdkWorks and SimWorks inside one NetScope using
 * VirtualPorts. The same NetScope bridge pattern connects any combination of
 * PcapWorks, DpdkWorks, NapatechWorks, and SimWorks.
 *
 * Start here
 * ----------
 * main()   wires DpdkWorks + SimWorks across vport0 -> vport1 on one NetScope
 *
 * See also
 * --------
 * <sly/networks/dpdk.hpp>
 * <sly/networks/sim.hpp>
 * c/ex890_net_scope_bridge.c
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <vector>

#include <sly/networks/dpdk.hpp>
#include <sly/networks/sim.hpp>
#include <sly/protocol/core/payload/payload.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::dpdk;
using namespace sly::networks::sim;
using sly::protocol::Payload;
using sly::protocol::tcpip::Udp;

namespace {

constexpr std::uint32_t kFrameCount = 8;
constexpr std::uint32_t kFrameLength = 64;

} /* namespace */

int main()
{
    try {
        /* 1. Create one shared NetScope hosting both DpdkWorks and SimWorks. */
        NetScope scope("net-scope-bridge");
        DpdkWorks dpdk("dpdk-bridge", scope,
                       DpdkSettings().enable_packet_dissector(true).no_huge(true).no_pci(true).no_telemetry(true));
        SimWorks sim("sim-bridge", scope);

        VirtualPort vport0 = scope.create_virtual_port("vport0");
        VirtualPort vport1 = scope.create_virtual_port("vport1");
        std::cout << "net scope bridge: " << scope.virtual_port_count() << " virtual ports\n";

        /* 2. Wire DpdkWorks Transmit -> vport0 -> SimWorks Forward -> vport1 -> DpdkWorks Capture. */
        PacketChannel tx_channel = dpdk.packet_channel("dpdk-tx");
        Transmit transmit = dpdk.transmit("tx", vport0).assign_to(tx_channel).apply();

        PacketChannel fwd_channel = sim.packet_channel("sim-fwd");
        Forward forward = sim.forward("fwd", vport0).tx_port(vport1).assign_to(fwd_channel).apply();

        PacketChannel rx_channel = dpdk.packet_channel("dpdk-rx");
        Capture capture = dpdk.capture("cap", vport1).assign_to(rx_channel).apply();

        /* 3. Run both workers on ONE shared TaskExecutor owned by NetScope. */
        TaskExecutor executor = scope.executor("bridge-%d");
        std::atomic<std::uint32_t> forwarded{0};
        std::atomic<std::uint32_t> received{0};

        /* SimWorks forwarder: fills each buffer from vport0 with a UDP frame. */
        executor.fork("sim-stamper", fwd_channel, [&](Task &, PacketChannel &ch) {
            while (ch.is_active()) {
                Packet &p = ch.get();
                std::uint32_t seq = forwarded.fetch_add(1u);
                std::vector<std::uint8_t> frame = SimFrames::udp(
                    6000, 6001, static_cast<std::uint8_t>(seq), 64, kFrameLength, 30);
                std::memcpy(p.data(), frame.data(), frame.size());
                p.descriptor().set_length(static_cast<std::uint32_t>(frame.size()));
                ch.release(p);
            }
        });

        /* DpdkWorks terminal: receives the bridged frames on vport1 and prints them. */
        executor.fork("dpdk-terminal", rx_channel, [&](Task &, PacketChannel &ch) {
            Udp udp;
            Payload payload;
            while (ch.is_active()) {
                Packet &p = ch.get();
                std::uint32_t seq = received.fetch_add(1u);
                std::cout << "  terminal frame " << seq << ": " << p.length() << " bytes";
                if (p.has_header(udp) && udp.payload(payload) && payload.length() > 0u) {
                    std::cout << ", UDP " << udp.src_port() << " -> " << udp.dst_port()
                              << ", sequence byte " << static_cast<unsigned>(payload.data()[0]);
                }
                std::cout << '\n';
                ch.release(p);
            }
        });

        /* 4. DpdkWorks Transmit releases empty buffers into vport0. */
        for (std::uint32_t i = 0; i < kFrameCount; i++) {
            Packet &p = tx_channel.get();
            tx_channel.release(p);
        }

        /* 5. Scheduled top-down shutdown on NetScope terminates both backends and executor;
              gentle shutdown drains the frames already bridged to the terminal. */
        scope.shutdown_after(std::chrono::milliseconds(500));
        scope.await_terminated();

        auto s0 = vport0.stats();
        auto s1 = vport1.stats();
        std::cout << "vport0: tx=" << s0.tx_packets() << " rx=" << s0.rx_packets()
                  << "; vport1: tx=" << s1.tx_packets() << " rx=" << s1.rx_packets()
                  << " (" << s1.rx_bytes() << " B)\n";
        std::cout << "net scope bridge: " << forwarded.load() << " forwarded, "
                  << received.load() << " received\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
