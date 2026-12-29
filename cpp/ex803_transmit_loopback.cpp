/*
 * Sly Technologies SDK - example ex803: transmit loopback (C++)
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
 * Opens SimWorks and creates a single RX+TX VirtualPort. A Transmit service
 * acquires writable buffers via a PacketChannel, fills each buffer in-place
 * with a UDP frame using non-const Packet::data() and
 * PacketDescriptor::set_length(), and releases it into the VirtualPort. A
 * Capture worker on the same VirtualPort receives and verifies every frame.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring (mode emulated here
 *                         via an RX+TX VirtualPort)
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * The same Transmit and Capture pipeline runs unchanged on PcapWorks,
 * DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   transmits UDP frames into a VirtualPort and verifies loopback RX
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/networks.hpp>
 * c/ex803_transmit_loopback.c
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <vector>

#include <sly/networks/sim.hpp>
#include <sly/protocol/core/payload/payload.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using sly::protocol::Payload;
using sly::protocol::tcpip::Udp;

namespace {

constexpr std::uint32_t kFrameCount = 5;
constexpr std::uint32_t kFrameLength = 60;

} /* namespace */

int main()
{
    try {
        /* 1. Open SimWorks with the packet dissector enabled and create an RX+TX VirtualPort. */
        SimWorks sim("transmit-loopback", SimSettings().enable_packet_dissector(true));
        VirtualPort sim0 = sim.create_virtual_port("sim0");

        /* 2. Attach Capture and Transmit channels to sim0. */
        PacketChannel rx_channel = sim.packet_channel("rx-0");
        Capture capture = sim.capture("rx", sim0).assign_to(rx_channel).apply();

        PacketChannel tx_channel = sim.packet_channel("tx-0");
        Transmit transmit = sim.transmit("tx", sim0).assign_to(tx_channel).apply();

        /* 3. Start the receiver task with blocking ch.get(). */
        TaskExecutor executor = sim.executor("receiver-%d");
        std::atomic<std::uint32_t> received{0};

        executor.fork("receiver", rx_channel, [&](Task &, PacketChannel &ch) {
            Udp udp;
            Payload payload;
            while (ch.is_active()) {
                Packet &p = ch.get();
                std::uint32_t seq = received.load();
                std::cout << "received frame " << seq << " (" << p.length() << " bytes";
                if (p.has_header(udp) && udp.payload(payload) && payload.length() > 0u) {
                    std::cout << ", UDP " << udp.src_port() << " -> " << udp.dst_port()
                              << ", sequence byte " << static_cast<unsigned>(payload.data()[0]);
                }
                std::cout << ")\n";
                ch.release(p);
                received.fetch_add(1u);
            }
        });

        /* 4. Fill transmit buffers with UDP frames and release them to sim0. */
        std::uint32_t sent = 0;
        for (std::uint32_t i = 0; i < kFrameCount; i++) {
            std::vector<std::uint8_t> frame = SimFrames::udp(6000, 6001, static_cast<std::uint8_t>(i),
                                                             64, kFrameLength, 30);
            Packet &tx = tx_channel.get();
            std::memcpy(tx.data(), frame.data(), frame.size());
            tx.descriptor().set_length(static_cast<std::uint32_t>(frame.size()));
            tx_channel.release(tx);
            sent++;
            std::cout << "sent frame " << i << " (" << frame.size() << " bytes)\n";
        }

        /* 5. Scheduled top-down shutdown cascades to capture, transmit, and executor;
              gentle shutdown drains the frames already looped back to the receiver. */
        sim.shutdown_after(std::chrono::milliseconds(500));
        sim.await_terminated();

        auto stats = sim0.stats();
        std::cout << "sim0 stats: tx=" << stats.tx_packets() << ", rx=" << stats.rx_packets() << '\n';
        std::cout << "transmit loopback: " << sent << " sent, " << received.load() << " received\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
