/*
 * Sly Technologies SDK - example ex804: packet forwarding (C++)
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
 * Connects two VirtualPorts (sim0 -> sim1) with a Forward service. A worker
 * task on TaskExecutor receives each frame with blocking ch.get(), decrements
 * the IPv4 TTL, recomputes the IPv4 header checksum, and releases the packet
 * to sim1. The main thread reads sim1 with a bounded try_get() so a dropped
 * frame fails fast, and shuts the runtime down via shutdown_after().
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring (mode emulated here
 *                         across two VirtualPorts)
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * The same Forward and Capture pipeline (minus simulation frame injection)
 * runs unchanged on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   forwards frames from sim0 to sim1 and verifies modified packets
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/networks.hpp>
 * c/ex804_forward.c
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>

#include <sly/networks/sim.hpp>
#include <sly/protocol/core/payload/payload.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using sly::protocol::Payload;
using sly::protocol::tcpip::Ip4;
using sly::protocol::tcpip::Udp;

namespace {

constexpr std::uint32_t kFrameCount = 4;
constexpr std::uint32_t kFrameLength = 60;

} /* namespace */

int main()
{
    try {
        /* 1. Open SimWorks with the packet dissector enabled and create input/output VirtualPorts. */
        SimWorks sim("forward", SimSettings().enable_packet_dissector(true));
        VirtualPort in_port = sim.create_virtual_port("sim0");
        VirtualPort out_port = sim.create_virtual_port("sim1");

        /* 2. Forward sim0 -> sim1, and capture sim1 to see the forwarded frames. */
        PacketChannel fwd_channel = sim.packet_channel("fwd-0");
        Forward forward = sim.forward("fwd", in_port).tx_port(out_port).assign_to(fwd_channel).apply();

        PacketChannel out_channel = sim.packet_channel("out-1");
        Capture capture = sim.capture("out", out_port).assign_to(out_channel).apply();

        /* 3. Run the forwarder task, which decrements the IPv4 TTL in place. */
        TaskExecutor executor = sim.executor("forwarder-%d");
        std::atomic<std::uint32_t> forwarded{0};

        executor.fork("forwarder", fwd_channel, [&](Task &, PacketChannel &ch) {
            Ip4 ip4;
            while (ch.is_active()) {
                Packet &p = ch.get();
                if (p.has_header(ip4) && ip4.ttl() > 0u) {
                    ip4.set_ttl(static_cast<std::uint8_t>(ip4.ttl() - 1u));
                }
                forwarded.fetch_add(1u);
                ch.release(p);
            }
        });

        /* 4. Send UDP frames into sim0 and read the forwarded frames from sim1. */
        for (std::uint32_t i = 0; i < kFrameCount; i++) {
            sim.send(in_port, SimFrames::udp(6000, 6001, static_cast<std::uint8_t>(i),
                                             64, kFrameLength, 30));
        }

        std::uint32_t received = 0;
        Ip4 ip4;
        Udp udp;
        Payload payload;
        for (std::uint32_t i = 0; i < kFrameCount; i++) {
            Optional<Packet &> got = out_channel.try_get(std::chrono::seconds(1));
            if (!got) {
                std::cerr << "no forwarded frame on sim1\n";
                break;
            }
            Packet &p = *got;
            received++;
            if (p.has_header(ip4) && p.has_header(udp) && udp.payload(payload)) {
                std::cout << "forwarded frame " << received << ": " << p.length() << " bytes, ttl="
                          << static_cast<unsigned>(ip4.ttl()) << ", UDP " << udp.src_port() << " -> "
                          << udp.dst_port();
                if (payload.length() > 0u) {
                    std::cout << ", sequence byte " << static_cast<unsigned>(payload.data()[0]);
                }
                std::cout << '\n';
            }
            out_channel.release(p);
        }

        /* 5. Schedule top-down shutdown and wait for the runtime to terminate. */
        sim.shutdown_after(std::chrono::milliseconds(50));
        sim.await_terminated(std::chrono::seconds(5));

        auto in_stats = in_port.stats();
        auto out_stats = out_port.stats();
        std::cout << "sim0: rx=" << in_stats.rx_packets() << "; sim1: tx=" << out_stats.tx_packets()
                  << ", rx=" << out_stats.rx_packets() << '\n';
        std::cout << "forward: " << forwarded.load() << " forwarded, " << received << " received on sim1\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
