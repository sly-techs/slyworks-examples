/*
 * Sly Technologies SDK - example ex806: custom Processor and ProtocolChannel (C++)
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
 * Runs custom processors in two modes on a VirtualPort:
 *   1) Capture::Builder::set_processor() installs a CountingPacketProcessor,
 *      derived from sly::protocol::PacketProcessor, on the capture. It replaces
 *      the internal protocol stack of the capture, and its process_packet()
 *      runs on each packet before the PacketChannel delivers it. Returning
 *      nullptr would drop the packet.
 *   2) ProtocolChannelSettings::processor() gives a SummaryProtocolProcessor,
 *      derived from sly::protocol::ProtocolProcessor, to a ProtocolChannel.
 *      Its process_protocol() runs once per packet when the ProtocolChannel
 *      is read and emits custom ProtocolArtifact summaries.
 *
 * set_processor(), set_stack() and set_dissector() are mutually exclusive full
 * replacements of the single processing slot of the capture channels, and a
 * custom processor cannot be combined with selectors, token settings, token
 * channels or passive protocol channels. apply() rejects such combinations.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sim.send() frame delivery. The same Processor and ProtocolChannel
 * code runs unchanged on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   runs both the PacketChannel and ProtocolChannel processor paths
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/protocol/core/stack/processor.hpp>
 * c/ex806_protocol_channel.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/protocol_artifact.hpp>
#include <sly/protocol/core/stack/processor.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
namespace proto = sly::protocol;
using sly::protocol::LayerContext;
using sly::protocol::ProcessorContext;
using sly::protocol::ProtocolArtifact;

namespace {

constexpr std::uint32_t kFrameCount = 4;
constexpr std::uint32_t kKindSummary = 0x1001u;

/* A custom protocol artifact: the sequence number and length of one packet. */
struct PacketSummary : ProtocolArtifact {
    PacketSummary() noexcept : ProtocolArtifact(kKindSummary) {}
    std::uint32_t sequence = 0;
    std::uint32_t length = 0;
};

/* Packet path: counts the packets delivered on a PacketChannel and passes them on unchanged. */
class CountingPacketProcessor : public proto::PacketProcessor {
public:
    sly_packet_t *process_packet(Packet &packet, ProcessorContext &, LayerContext &) noexcept override
    {
        packet_calls++;
        return packet.raw();
    }

    std::uint64_t packet_calls = 0;
};

/* Protocol path: builds a PacketSummary for each packet and emits it. */
class SummaryProtocolProcessor : public proto::ProtocolProcessor {
public:
    void process_protocol(ProtocolArtifact *, ProcessorContext &ctx, LayerContext &layer) noexcept override
    {
        const std::uint64_t idx = protocol_calls++;
        PacketSummary &summary = summaries[idx % kFrameCount];
        summary.kind(kKindSummary);
        summary.sequence = static_cast<std::uint32_t>(idx + 1u);
        summary.length = layer.packet() != nullptr ? Packet(layer.packet()).length() : 0u;
        ctx.emit_artifact(summary);
    }

    std::uint64_t protocol_calls = 0;
    PacketSummary summaries[kFrameCount]{};
};

void send_frames(SimWorks &sim, VirtualPort &vp)
{
    for (std::uint32_t i = 0; i < kFrameCount; i++) {
        sim.send(vp, SimFrames::udp(6000, 6001, static_cast<std::uint8_t>(i),
                                    64, static_cast<std::uint16_t>(60 + i * 8), 30));
    }
}

} /* namespace */

int main()
{
    try {
        /* 1. PacketChannel path: process_packet runs on each packet before get(). */
        {
            SimWorks sim("protocol-packet-path");
            VirtualPort sim0 = sim.create_virtual_port("sim0");
            CountingPacketProcessor processor;
            PacketChannel channel = sim.packet_channel("rx-0");
            Capture capture = sim.capture("packets", sim0)
                                  .assign_to(channel)
                                  .set_processor(processor)
                                  .apply();

            send_frames(sim, sim0);

            std::cout << "packet channel (process_packet path):\n";
            std::uint32_t packets = 0;
            while (packets < kFrameCount && channel.is_active()) {
                Packet &p = channel.get();
                packets++;
                std::cout << "  packet " << packets << ": " << p.length() << " bytes\n";
                channel.release(p);
            }
            sim.shutdown();
            sim.await_terminated(std::chrono::seconds(5));
            std::cout << "  packets " << packets << ", process_packet calls " << processor.packet_calls << '\n';
        }

        /* 2. ProtocolChannel path: process_protocol emits custom ProtocolArtifacts. */
        {
            SimWorks sim("protocol-artifact-path");
            VirtualPort sim0 = sim.create_virtual_port("sim0");
            SummaryProtocolProcessor processor;
            ProtocolChannel protocol_channel = sim.protocol_channel(
                "summaries", ProtocolChannelSettings().processor(processor));
            Capture capture = sim.capture("protocols", sim0).assign_to(protocol_channel).apply();

            send_frames(sim, sim0);

            std::cout << "protocol channel (process_protocol path):\n";
            std::uint32_t artifacts = 0;
            while (artifacts < kFrameCount && protocol_channel.is_active()) {
                ProtocolArtifact &artifact = protocol_channel.get();
                artifacts++;
                const auto *summary = static_cast<const PacketSummary *>(&artifact);
                std::cout << "  artifact " << artifacts << ": kind 0x" << std::hex << artifact.kind()
                          << std::dec << ", sequence " << summary->sequence
                          << ", length " << summary->length << '\n';
                protocol_channel.release(artifact);
            }
            sim.shutdown();
            sim.await_terminated(std::chrono::seconds(5));
            std::cout << "  artifacts " << artifacts << ", process_protocol calls "
                      << processor.protocol_calls << '\n';
        }
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
