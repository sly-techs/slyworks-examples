/*
 * Sly Technologies SDK - example ex810: SIM Assign rules, HashPolicy, and lcore placement (C++)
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
 * Distributes traffic from one SIM port with 5 RX queues across a group of
 * 5 PacketChannels using two priority-ordered Assign rules. Rule 0 matches
 * TCP packets and spreads them across the first 4 channels with a
 * HashPolicy that selects a symmetric 5-tuple hash for TCP and UDP and
 * falls back to a symmetric 2-tuple hash for other IP traffic. Rule 1
 * matches every remaining packet and sends it to the 5th channel. The
 * Capture pins its 5 workers to lcores 1..5 with lcore_range(), and one
 * TaskExecutor task per channel counts the packets it receives.
 *
 * 160 TCP flows are injected in both directions with different client
 * addresses and ports; the symmetric hash keeps both directions of each
 * flow on the same channel. Five UDP frames follow and are expected on the
 * 5th channel.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses SimMode::Loopback with a SIM port in RX queue recycle
 * mode. The same Assign, HashPolicy, and lcore placement code runs
 * unchanged on DpdkWorks and NapatechWorks, where the backend maps the
 * rules onto NIC flow rules, RSS, or NTPL.
 *
 * Start here
 * ----------
 * main()   creates the channel group, binds the Capture with the Assign
 *          rules and HashPolicy, injects the traffic, and prints the
 *          distribution
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/networks.hpp>
 * <sly/networks/hash_type.hpp>
 * cpp/ex805_tasks_and_sessions.cpp
 */

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <utility>
#include <vector>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using sly::protocol::PacketFilter;

namespace {

constexpr std::size_t kChannelCount = 5;
constexpr std::size_t kTcpChannelCount = 4;
constexpr std::uint16_t kFlowsPerChannel = 40;
constexpr std::uint16_t kTcpFlowCount = kFlowsPerChannel * kTcpChannelCount;
constexpr std::uint16_t kUdpFrameCount = 5;
constexpr std::uint32_t kFirstLcore = 1;

/* Offsets of the IPv4 header, its checksum, and the TCP header in an Ethernet II frame. */
constexpr std::size_t kIpv4Header = 14;
constexpr std::size_t kIpv4Checksum = kIpv4Header + 10;
constexpr std::size_t kTcpHeader = kIpv4Header + 20;

std::uint16_t read16(const std::vector<std::uint8_t> &frame, std::size_t offset)
{
    return static_cast<std::uint16_t>((frame[offset] << 8) | frame[offset + 1]);
}

void write16(std::vector<std::uint8_t> &frame, std::size_t offset, std::uint16_t value)
{
    frame[offset] = static_cast<std::uint8_t>(value >> 8);
    frame[offset + 1] = static_cast<std::uint8_t>(value & 0xFFu);
}

std::uint16_t finish_checksum(std::uint32_t sum)
{
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<std::uint16_t>(~sum & 0xFFFFu);
}

/* Recomputes the IPv4 header checksum after an address change. */
void update_ipv4_checksum(std::vector<std::uint8_t> &frame)
{
    write16(frame, kIpv4Checksum, 0);
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < 20; i += 2) {
        sum += read16(frame, kIpv4Header + i);
    }
    write16(frame, kIpv4Checksum, finish_checksum(sum));
}

/* Recomputes the TCP checksum over the IPv4 pseudo header and the TCP segment. */
void update_tcp_checksum(std::vector<std::uint8_t> &frame)
{
    constexpr std::size_t kTcpChecksum = kTcpHeader + 16;
    write16(frame, kTcpChecksum, 0);
    const std::size_t tcp_len = frame.size() - kTcpHeader;
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < 8; i += 2) {
        sum += read16(frame, kIpv4Header + 12 + i);
    }
    sum += 6u;
    sum += static_cast<std::uint32_t>(tcp_len);
    for (std::size_t i = 0; i + 1 < tcp_len; i += 2) {
        sum += read16(frame, kTcpHeader + i);
    }
    if ((tcp_len & 1u) != 0u) {
        sum += static_cast<std::uint32_t>(frame.back()) << 8;
    }
    write16(frame, kTcpChecksum, finish_checksum(sum));
}

/*
 * Builds one direction of a TCP flow between client 192.0.<group>.<host>
 * and server 198.51.100.10. SimFrames::tcp() always uses 192.0.2.1 as the
 * source address, so the client address is written into the frame here,
 * as the source for the forward direction and as the destination for the
 * reverse direction, and both checksums are recomputed.
 */
std::vector<std::uint8_t> tcp_frame(std::uint16_t src_port, std::uint16_t dst_port,
                                    std::uint8_t client_group, std::uint8_t client_host,
                                    bool reverse, std::uint8_t sequence)
{
    std::vector<std::uint8_t> frame = SimFrames::tcp(src_port, dst_port, 64, 10, 64, sequence);
    const std::size_t client = reverse ? kIpv4Header + 16 : kIpv4Header + 12;
    frame[client + 2] = client_group;
    frame[client + 3] = client_host;
    update_ipv4_checksum(frame);
    update_tcp_checksum(frame);
    return frame;
}

} /* namespace */

int main()
{
    try {
        /* 1. Open a Loopback SIM session. */
        SimSettings settings;
        settings.mode(SimMode::Loopback)
                .enable_packet_dissector(true)
                .descriptor_type(SLY_DESCRIPTOR_TYPE2);

        SimWorks sim("sim-assign-hash", settings);

        /* 2. Create 1 RX+TX port with 5 RX queues in RX queue recycle mode (without prefill, so send() can inject frames). */
        VirtualPort sim0 = sim.create_port(
            "sim0",
            SimPort()
                .rx_tx()
                .rx_queue_count(5)
                .ring_capacity(1024)
                .recycle_mode(SimRecycle::RxQueue));

        /* 3. Create a group of 5 PacketChannels, one per RX queue. */
        std::span<PacketChannel> channels = sim.packet_channels("rt-%6$s/grp-%3$d/ch-%2$d", 5);

        /* 4. Build a priority-ordered HashPolicy: symmetric 5-tuple for TCP/UDP,
         *    falling back to symmetric 2-tuple for other IP traffic. */
        HashPolicy policy;
        policy.add(HashRule(HashType::HASH_5_TUPLE_SORTED)
                       .priority(0)
                       .algorithm(HashAlgorithm::TOEPLITZ)
                       .layer3(SLY_HASH_L3_IP)
                       .layer4(SLY_HASH_L4_TCP | SLY_HASH_L4_UDP))
              .add(HashRule(HashType::HASH_2_TUPLE_SORTED)
                       .priority(1)
                       .layer3(SLY_HASH_L3_IP));

        /* 5. Bind the Capture with two Assign rules and pin its workers to lcores 1..5:
         *    rule 0 spreads TCP packets across channels 0..3 with the HashPolicy,
         *    rule 1 sends every other packet to channel 4. */
        const PacketFilter tcp_only = PacketFilter::of().ip4().tcp();

        Capture cap = sim.capture("sim-dist", sim0)
                         .lcore_range(kFirstLcore, kFirstLcore + kChannelCount - 1)
                         .assign(Assign(0)
                                     .filter(tcp_only)
                                     .to(channels.subspan(0, kTcpChannelCount))
                                     .hash(policy)
                                     .color(1)
                                     .tag("tcp-flows"))
                         .assign(Assign(1)
                                     .match_all()
                                     .to(channels[4])
                                     .color(2)
                                     .tag("non-tcp"))
                         .apply();

        /* 6. Fork one TaskExecutor worker per channel. */
        TaskExecutor executor = sim.executor("worker-%d");
        std::array<std::atomic<std::uint64_t>, kChannelCount> counts{};

        for (std::size_t q = 0; q < channels.size(); ++q) {
            executor.fork("rx-worker", channels[q], [&, q](Task &, PacketChannel &ch) {
                while (ch.is_active()) {
                    Packet &p = ch.get();
                    counts[q].fetch_add(1u, std::memory_order_relaxed);
                    ch.release(p);
                }
            });
        }

        /* 7. Inject 160 TCP flows in both directions (320 packets), each flow with its own
         *    client address and port; the symmetric 5-tuple keeps both directions of each
         *    flow on the same channel. */
        for (std::uint16_t i = 0; i < kTcpFlowCount; ++i) {
            const auto client_port = static_cast<std::uint16_t>(40000 + i);
            const auto client_group = static_cast<std::uint8_t>(2 + i / 250);
            const auto client_host = static_cast<std::uint8_t>(1 + i % 250);
            const auto sequence = static_cast<std::uint8_t>(i);
            sim.send(sim0, tcp_frame(client_port, 443, client_group, client_host, false, sequence));
            sim.send(sim0, tcp_frame(443, client_port, client_group, client_host, true, sequence));
        }

        /* 8. Inject 5 UDP frames, which do not match rule 0 and are expected on channel 4. */
        for (std::uint16_t i = 0; i < kUdpFrameCount; ++i) {
            sim.send(sim0, SimFrames::udp(static_cast<std::uint16_t>(6000 + i), 53,
                                          static_cast<std::uint8_t>(i)));
        }

        /* 9. Schedule a gentle shutdown so the injected frames are delivered and drained
         *    before the Capture and TaskExecutor terminate. */
        sim.shutdown_after(std::chrono::milliseconds(500));
        sim.await_terminated(std::chrono::seconds(5));

        std::uint64_t total = 0;
        for (std::size_t q = 0; q < channels.size(); ++q) {
            const std::uint64_t n = counts[q].load();
            total += n;
            std::cout << channels[q].name() << " (lcore " << (kFirstLcore + q) << "): "
                      << n << " packets\n";
        }
        std::cout << "total: " << total << " packets\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
