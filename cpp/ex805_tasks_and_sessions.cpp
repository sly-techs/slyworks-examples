/*
 * Sly Technologies SDK - example ex805: tasks, sessions, and token channels (C++)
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
 * Demonstrates TaskExecutor, TaskGroup, PacketChannel, and TokenChannel
 * coordination under a single top-down scheduled shutdown. A producer sends
 * frames into a VirtualPort, a packet worker emits tokens with try_emit(),
 * and a token worker consumes them. The live ServiceSession tree is printed
 * with render_tree() before shutdown_after() terminates the entire hierarchy.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sim.send() frame delivery. The same task, session, and token
 * channel code runs unchanged on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   starts packet and token workers, prints session tree, shuts down
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/networks.hpp>
 * c/ex805_tasks_and_sessions.c
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <vector>

#include <sly/networks/sim.hpp>
#include <sly/protocol/core/token.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;

namespace {

constexpr std::uint32_t kTokenKindPacket = 1;
constexpr std::uint32_t kFrameCount = 16;

} /* namespace */

int main()
{
    try {
        /* 1. Open SimWorks and create a VirtualPort. */
        SimWorks sim("tasks-and-sessions");
        VirtualPort sim0 = sim.create_virtual_port("sim0");

        /* 2. Capture sim0 into a PacketChannel and a TokenChannel. */
        PacketChannel channel = sim.packet_channel("rx-0");
        TokenChannel tokens = sim.token_channel("packet-events", TokenChannelSettings().capacity(64));
        Capture capture = sim.capture("cap", sim0).assign_to(channel).assign_to(tokens).apply();

        /* 3. Start the packet reader on a TaskExecutor and the token reader in a TaskGroup. */
        TaskExecutor executor = sim.executor("worker-%d");
        TaskGroup token_group = executor.create_group("token-readers");

        std::atomic<std::uint32_t> packets_seen{0};
        std::atomic<std::uint32_t> tokens_seen{0};

        executor.fork("packet-reader", channel, [&](Task &, PacketChannel &ch) {
            while (ch.is_active()) {
                Packet &p = ch.get();
                packets_seen.fetch_add(1u);

                TokenValue token;
                token.kind(kTokenKindPacket).data_length(4u);
                token.data()[0] = static_cast<std::uint8_t>(p.length() & 0xffu);
                tokens.try_emit(token);

                ch.release(p);
            }
        });

        token_group.fork("token-reader", tokens, [&](Task &, TokenChannel &tc) {
            while (tc.is_active()) {
                TokenValue token = tc.get();
                if (token.kind() == kTokenKindPacket) {
                    tokens_seen.fetch_add(1u);
                }
            }
        });

        /* 4. Feed frames into sim0 and print the live session hierarchy. */
        std::vector<std::uint8_t> frame = SimFrames::udp(6000, 6001, 0, 64, 64, 10);
        for (std::uint32_t i = 0; i < kFrameCount; i++) {
            sim.send(sim0, frame);
        }

        std::cout << "live session hierarchy:\n" << sim.render_tree();

        /* 5. Gentle shutdown drains the packets and tokens already delivered to the workers. */
        sim.shutdown_after(std::chrono::milliseconds(500));
        sim.await_terminated();

        std::cout << "\ntasks and sessions: " << packets_seen.load() << " packets, "
                  << tokens_seen.load() << " tokens\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
