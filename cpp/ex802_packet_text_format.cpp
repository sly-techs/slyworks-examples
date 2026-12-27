/*
 * Sly Technologies SDK - example ex802: packet text formatting (C++)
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
 * Captures Ethernet/IPv4/TCP and Ethernet/IPv4/UDP frames from a VirtualPort
 * on SimWorks, attaches a TYPE2 descriptor timestamp to each packet, and
 * renders packets as text at SUMMARY, HIGH, and DEBUG detail levels using
 * Packet::to_text() / Packet::to_string() and a TextRenderer with FrameTiming.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sim.send() frame delivery. The same capture and text-rendering
 * code (minus simulation frame injection) runs unchanged on PcapWorks,
 * DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   captures frames on a VirtualPort and renders each detail level
 *
 * See also
 * --------
 * <sly/common/text/renderer.hpp>
 * <sly/protocol/core/text.hpp>
 * c/ex802_packet_text_format.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <string>

#include <sly/common/text/emitter.hpp>
#include <sly/common/text/renderer.hpp>
#include <sly/common/time/timestamp.hpp>
#include <sly/networks/sim.hpp>
#include <sly/protocol/core/descriptor/descriptor.hpp>
#include <sly/protocol/core/text.hpp>
#include <sly/protocol/core/tracker.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using namespace std::chrono_literals;
using sly::common::Timestamp;
using sly::common::text::Contexts;
using sly::common::text::Detail;
using sly::common::text::TextRenderer;
using sly::protocol::DescriptorType;
using sly::protocol::FrameTiming;

namespace {

constexpr std::int64_t kBaseEpochNs = 1700000000000000000LL;

} /* namespace */

int main()
{
    try {
        /* 1. Open SimWorks with the packet dissector enabled and create a VirtualPort. */
        SimWorks sim("packet-text-format", SimSettings().enable_packet_dissector(true));
        VirtualPort sim0 = sim.create_virtual_port("sim0");

        /* 2. Capture sim0 into a PacketChannel, with TYPE2 descriptors that carry timestamps. */
        PacketChannel channel = sim.packet_channel("rx-0");
        Capture capture = sim.capture("cap", sim0)
                              .assign_to(channel)
                              .descriptor_type(DescriptorType::Type2)
                              .apply();
        TaskExecutor executor = sim.executor("render-%d");

        std::uint32_t rendered = 0;
        sly::protocol::tracker::FrameTimingTracker timing_tracker;
        const Timestamp base = Timestamp::of_epoch_nanos(kBaseEpochNs);
        TextRenderer renderer;

        /* 3. Run the renderer on its own task, using blocking ch.get(). */
        executor.fork("renderer", channel, [&](Task &, PacketChannel &ch) {
            while (ch.is_active()) {
                Packet &p = ch.get();
                std::uint32_t idx = rendered + 1u;

                /* Stamp the frame 10 ms after the previous one. */
                p.descriptor().set_timestamp(base + (idx - 1u) * 10ms);
                timing_tracker.update(p);

                if (idx == 1u) {
                    std::cout << "=== frame " << idx << ", detail SUMMARY ===\n"
                              << p.to_text(Detail::SUMMARY).str();
                } else if (idx == 2u) {
                    std::cout << "\n=== frame " << idx << ", detail HIGH ===\n"
                              << p.to_string(Detail::HIGH);
                } else {
                    /* DEBUG adds frame timing, passed to the renderer as a context. */
                    FrameTiming timing = timing_tracker.timing();
                    std::string out;
                    std::cout << "\n=== frame " << idx << ", detail DEBUG ===\n";
                    renderer.render_to(out, Packet::data_emitter(), p, Detail::DEBUG,
                                       Contexts::empty().with(timing));
                    std::cout << out;
                }
                ch.release(p);
                rendered++;
            }
        });

        /* 4. Send three frames (TCP, UDP, TCP) into sim0. */
        sim.send(sim0, SimFrames::tcp(50000, 443, 16, 10, 64, 0));
        sim.send(sim0, SimFrames::udp(6000, 6001, 1, 64, 60, 20));
        sim.send(sim0, SimFrames::tcp(50001, 443, 16, 30, 64, 2));

        /* 5. Scheduled top-down shutdown cascades to capture, channels, and executor;
              gentle shutdown drains the frames already delivered to the renderer. */
        sim.shutdown_after(500ms);
        sim.await_terminated();

        std::cout << "\npacket text format: " << rendered << " frames rendered\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
