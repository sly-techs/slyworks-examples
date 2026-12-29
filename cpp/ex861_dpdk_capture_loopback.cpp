/*
 * Sly Technologies SDK - example ex861: DPDK capture loopback (C++)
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
 *
 * Overview
 * --------
 * Shows a basic DPDK transmit and capture loopback without privileges. The
 * DPDK environment abstraction layer (EAL) starts with --no-huge --no-pci
 * --no-telemetry and the net_ring0 virtual device. A Capture
 * on net_ring0 delivers received frames to a PacketChannel, and a Transmit
 * on the same port sends Ethernet / IPv4 / UDP frames. The net_ring device
 * loops transmitted frames back to its own receive queue, so the capture
 * receives them as DPDK mbufs bound to packets without copying. The
 * captured packets are read with a PacketIterator, which prints each
 * packet's 1-based frame number, length and UDP destination port.
 *
 * Start here
 * ----------
 * main()   sends frames on net_ring0 and prints the captured packets
 *
 * See also
 * --------
 * <sly/networks/dpdk.hpp>
 * c/ex861_dpdk_capture_loopback.c
 */

#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

#include <sly/networks/dpdk.hpp>
#include <sly/protocol/core/wire_frames.hpp>

namespace {

constexpr std::uint32_t kFrameCount = 4u;
constexpr std::uint32_t kFrameLength = 60u;

using sly::protocol::WireFrames;

} /* namespace */

int main()
{
    using sly::networks::Capture;
    using sly::networks::PacketIterator;
    using sly::networks::Packet;
    using sly::networks::PacketChannel;
    using sly::networks::Transmit;
    using sly::networks::dpdk::DpdkSettings;
    using sly::networks::dpdk::DpdkWorks;


    DpdkSettings settings;
    settings.no_huge().no_pci().no_telemetry().vdev("net_ring0").tx_burst_size(1u);

    try {
        DpdkWorks w("ex861", settings);
        PacketChannel rx = w.packet_channel("rx");
        Capture cap = w.capture("cap", "net_ring0").assign_to(rx).apply();
        PacketChannel tx_ch = w.packet_channel("tx");
        Transmit tx = w.transmit("tx").ports("net_ring0").assign_to(tx_ch).apply();

        for (std::uint32_t i = 0; i < kFrameCount; i++) {
            std::vector<std::uint8_t> f = WireFrames::udp(5000u, static_cast<std::uint16_t>(9000u + i), 0u, 64u,
                                                          static_cast<std::uint16_t>(kFrameLength), 30u);
            Packet &p = tx_ch.get();
            std::memcpy(p.data(), f.data(), f.size());
            p.get()->view.len = static_cast<std::uint32_t>(f.size());
            tx_ch.release(p);
        }
        std::cout << "ex861: transmitted " << kFrameCount << " frames on net_ring0\n";

        /*
         * A PacketIterator blocks for the next packet, so the capture is shut
         * down once every transmitted frame has arrived; the iterator then ends.
         */
        std::uint32_t got = 0u;
        PacketIterator iter(rx);
        for (Packet &p : iter) {
            const std::uint8_t *d = p.data();
            std::cout << "  frame " << p.frame_number() << ": length=" << p.length() << " udp dst port="
                      << (d != nullptr ? static_cast<unsigned>(d[36] << 8 | d[37]) : 0u) << '\n';
            got++;
            if (got == kFrameCount) {
                cap.shutdown();
            }
        }
        std::cout << "ex861: captured " << got << " of " << kFrameCount << " frames\n";
        tx.shutdown();
        cap.shutdown();
        return got == kFrameCount ? 0 : 1;
    } catch (const std::exception &e) {
        std::cerr << "ex861: " << e.what() << '\n';
        return 1;
    }
}
