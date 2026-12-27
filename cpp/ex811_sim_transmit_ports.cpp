/*
 * Sly Technologies SDK - example ex811: SIM Transmit with multiple TX ports (C++)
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
 * Opens a SimWorks session with two SIM ports, sim0 (TX port 0) and sim1
 * (TX port 1), and binds one Transmit service to a single TX channel
 * without naming a port. The Transmit defaults to TX port 0 and hands out
 * writable packets from a finite ring of 64 pre-allocated TYPE2 entries of
 * 256 bytes each. A TX worker fills each packet in place with an
 * Ethernet/IPv4/UDP frame, chooses the destination port per packet with
 * PacketDescriptor::set_tx_port(), and marks some packets with
 * PacketDescriptor::set_tx_ignore(true) so they are recycled without being
 * transmitted. One Capture per SIM port delivers the transmitted frames to
 * its own RX channel, where an RX worker counts them.
 *
 * Of the 25 generated packets, 10 are routed to port 0, 10 are routed to
 * port 1, and 5 are ignored, so sim0 and sim1 each capture 10 frames.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses two SIM ports in RX queue recycle mode. On
 * NapatechWorks the TX buffer and packet allocation are defined externally
 * in ntconfig, so the Transmit packet_count(), packet_size(), and
 * using_descriptor() settings must match that configuration. DpdkWorks
 * pre-allocates its TX entries from a DPDK mempool, and PcapWorks and
 * SimWorks pre-allocate them from the SDK memory pool.
 *
 * Start here
 * ----------
 * main()   creates the two SIM ports, the TX and RX channels, the Transmit
 *          and Capture services, forks the TX and RX workers, and prints
 *          the transmit and capture summary
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/networks/sim_frames.hpp>
 * <sly/networks.hpp>
 * cpp/ex803_transmit_loopback.cpp
 * cpp/ex810_sim_assign_hash_lcore.cpp
 */

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <span>
#include <vector>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;

namespace {

constexpr std::uint32_t kPortCount = 2;
constexpr std::uint32_t kPacketCount = 25;
constexpr std::uint32_t kPacketsPerPort = 10;
constexpr std::uint16_t kFrameLength = 64;

} /* namespace */

int main()
{
    try {
        /* 1. Open a SIM session and create 2 RX+TX ports, sim0 (port 0) and sim1 (port 1),
         *    in RX queue recycle mode. */
        SimWorks sim("sim-tx-ports");

        SimPort port_cfg;
        port_cfg.rx_tx()
                .ring_capacity(1024)
                .recycle_mode(SimRecycle::RxQueue);

        VirtualPort sim0 = sim.create_port("sim0", port_cfg);
        VirtualPort sim1 = sim.create_port("sim1", port_cfg);
        std::array<VirtualPort *, kPortCount> ports{&sim0, &sim1};

        /* 2. Create 1 TX channel and 2 RX channels, one per SIM port. */
        PacketChannel tx_ch = sim.packet_channel("tx");
        std::span<PacketChannel> rx_chs = sim.packet_channels("rt-%6$s/rx-%2$d", kPortCount);

        /* 3. Bind the Transmit to the TX channel with TX port 0 as the default route.
         *    Its finite TX ring pre-allocates 64 TYPE2 entries of 256 bytes each. */
        Transmit transmit = sim.transmit("tx")
                               .tx_port(0)
                               .tx_ignore(false)
                               .using_descriptor(SLY_DESCRIPTOR_TYPE2)
                               .packet_count(64)
                               .packet_size(256)
                               .assign_to(tx_ch)
                               .apply();

        /* 4. Bind one Capture per SIM port to its RX channel. */
        Capture cap0 = sim.capture("rx0", sim0).assign_to(rx_chs[0]).apply();
        Capture cap1 = sim.capture("rx1", sim1).assign_to(rx_chs[1]).apply();

        /* 5. Fork the TX worker and one RX worker per RX channel. */
        TaskExecutor executor = sim.executor("worker-%d");
        std::atomic<std::uint32_t> generated{0};
        std::array<std::atomic<std::uint32_t>, kPortCount> routed{};
        std::atomic<std::uint32_t> ignored{0};
        std::array<std::atomic<std::uint32_t>, kPortCount> captured{};

        executor.fork("tx-worker", tx_ch, [&](Task &, PacketChannel &ch) {
            for (std::uint32_t i = 0; i < kPacketCount; ++i) {
                Packet &pkt = ch.get();

                /* Write an Ethernet/IPv4/UDP frame into the writable TX buffer. */
                std::vector<std::uint8_t> frame = SimFrames::udp(6000, 6001, static_cast<std::uint8_t>(i),
                                                                 64, kFrameLength, 30);
                std::memcpy(pkt.data(), frame.data(), frame.size());
                pkt.descriptor().set_length(static_cast<std::uint32_t>(frame.size()));

                /* Route 10 packets to port 0, 10 packets to port 1, and ignore the last 5. */
                if (i < kPacketsPerPort) {
                    pkt.descriptor().set_tx_port(0);
                    routed[0].fetch_add(1u);
                } else if (i < 2 * kPacketsPerPort) {
                    pkt.descriptor().set_tx_port(1);
                    routed[1].fetch_add(1u);
                } else {
                    pkt.descriptor().set_tx_ignore(true);
                    ignored.fetch_add(1u);
                }

                ch.release(pkt);
                generated.fetch_add(1u);
            }

            /* Schedule a gentle shutdown so the transmitted frames are delivered
             * and drained before the services and workers terminate. */
            sim.shutdown_after(std::chrono::milliseconds(100));
        });

        for (std::uint32_t p = 0; p < rx_chs.size(); ++p) {
            executor.fork("rx-worker", rx_chs[p], [&, p](Task &, PacketChannel &ch) {
                while (ch.is_active()) {
                    Packet &pkt = ch.get();
                    captured[p].fetch_add(1u);
                    ch.release(pkt);
                }
            });
        }

        /* 6. Wait for the session to terminate and print the summary. */
        sim.await_terminated(std::chrono::seconds(5));

        std::cout << "TX generated: " << generated.load() << " ("
                  << routed[0].load() << " -> port 0, "
                  << routed[1].load() << " -> port 1, "
                  << ignored.load() << " ignored)\n";
        for (std::uint32_t p = 0; p < kPortCount; ++p) {
            std::cout << "RX captured on " << ports[p]->name() << " (" << rx_chs[p].name() << "): "
                      << captured[p].load() << " packets\n";
        }
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
