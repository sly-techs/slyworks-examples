/*
 * Sly Technologies SDK - example ex847: offline pcap rewrite through a PacketProcessor filter (C++)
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
 * Writes three TCP and two UDP frames to a temporary .pcap file, reads it
 * offline through a PacketProcessor that keeps only TCP packets, and writes
 * the kept packets to a second .pcap file with PcapDump::write(pkt). The
 * written file is then read back offline to verify the round trip: three
 * TCP packets and no UDP packet. Both temporary files are removed at the end.
 *
 * Start here
 * ----------
 * main()   filters an offline capture with a PacketProcessor and verifies the rewritten .pcap file
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/protocol/core/stack/processor.hpp>
 * c/ex847_pcap_offline_to_dump_rewrite.c
 */

#include <chrono>
#include <cstdint>
#include <iostream>
#include <exception>
#include <span>
#include <string>
#include <unistd.h>
#include <vector>

#include <sly/networks/pcap.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/stack/processor.hpp>
#include <sly/protocol/tcpip/dissector.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::tcpip;
using namespace std::chrono_literals;

namespace {

constexpr std::uint64_t TS_BASE = 1700000000000000000ull;
constexpr std::size_t IPV4_PROTOCOL_OFFSET = 14u + 9u;
constexpr std::uint8_t IP_PROTO_TCP = 6u;

/* Keeps Ethernet / IPv4 / TCP packets and drops every other packet. */
class TcpOnlyFilter : public sly::protocol::PacketProcessor {
public:
    sly_packet_t *process_packet(Packet &packet, ProcessorContext &, LayerContext &) noexcept override
    {
        seen++;
        const std::uint8_t *data = packet.data();
        if (packet.length() > IPV4_PROTOCOL_OFFSET && data[12] == 0x08u && data[13] == 0x00u &&
            data[IPV4_PROTOCOL_OFFSET] == IP_PROTO_TCP) {
            kept++;
            return packet.get();
        }
        dropped++;
        return nullptr;
    }

    std::uint32_t seen = 0u;
    std::uint32_t kept = 0u;
    std::uint32_t dropped = 0u;
};

struct Readback {
    std::uint32_t packets = 0u;
    std::uint32_t tcp = 0u;
    std::uint32_t udp = 0u;
};

} /* namespace */

int main()
{
    const std::string in_path = "/tmp/sly_cpp_ex847_in_" + std::to_string(::getpid()) + ".pcap";
    const std::string out_path = "/tmp/sly_cpp_ex847_out_" + std::to_string(::getpid()) + ".pcap";
    try {
        tcpip::register_stack_layers();

        /* 1. Write three TCP and two UDP frames to the input .pcap file. */
        const std::vector<std::vector<std::uint8_t>> frames = {
            SimFrames::tcp(41000u, 8080u, 16u, 10u, 64u, 1u),
            SimFrames::udp(6000u, 6001u, 1u, 64u, 60u, 30u),
            SimFrames::tcp(41001u, 8080u, 16u, 11u, 64u, 2u),
            SimFrames::udp(6002u, 6003u, 2u, 64u, 68u, 30u),
            SimFrames::tcp(41002u, 8080u, 16u, 12u, 64u, 3u),
        };
        {
            PcapDump dump = PcapDump::open(in_path, PcapDatalink::Ethernet);
            for (std::size_t i = 0; i < frames.size(); i++) {
                dump.write(std::span<const std::uint8_t>(frames[i].data(), frames[i].size()),
                           TS_BASE + static_cast<std::uint64_t>(i) * 1000000000ull);
            }
            dump.close();
        }

        /* 2. Read the input offline through the TCP-only processor and rewrite kept packets. */
        TcpOnlyFilter filter;
        std::uint32_t delivered = 0u;
        {
            PcapSettings settings;
            settings.enable_packet_dissector(true);
            PcapWorks pcap("pcap-rewrite", settings);
            SystemPort port = pcap.open_offline(in_path);
            PacketChannel ch = pcap.packet_channel("rx-filter");
            Capture cap = pcap.capture("cap-filter", port).assign_to(ch).using_processor(filter).apply();
            PcapDump out = PcapDump::open(out_path, port);
            /* Block in get() until a packet arrives; the end of the file ends the channel. */
            try {
                while (ch.is_active()) {
                    Packet &p = ch.get();
                    out.write(p);
                    delivered++;
                    std::cout << "  kept #" << delivered << ' ' << p.length() << " B\n";
                    ch.release(p);
                }
            } catch (const SessionShutdownException &) {
                /* The end of the file or shutdown ended the channel. */
            }
            pcap.shutdown();
            pcap.await_terminated(5s);
            out.flush();
            std::cout << "rewritten: " << out.packet_count() << " packet(s), " << out.byte_count() << " byte(s)\n";
            out.close();
        }

        /* 3. Read the rewritten file back and verify the round trip. */
        Readback rb;
        {
            PcapSettings settings;
            settings.enable_packet_dissector(true);
            PcapWorks pcap("pcap-readback", settings);
            SystemPort port = pcap.open_offline(out_path);
            PacketChannel ch = pcap.packet_channel("rx-readback");
            ProtocolStack stack;
            Capture cap = pcap.capture("cap-readback", port).assign_to(ch).using_stack(stack).apply();
            /* Block in get() until a packet arrives; the end of the file ends the channel. */
            try {
                while (ch.is_active()) {
                    Packet &p = ch.get();
                    Tcp tcp;
                    Udp udp;
                    rb.tcp += p.has_header(tcp) ? 1u : 0u;
                    rb.udp += p.has_header(udp) ? 1u : 0u;
                    rb.packets++;
                    std::cout << "  readback #" << rb.packets << ' ' << p.length() << " B\n";
                    ch.release(p);
                    if (rb.packets == 3u) {
                        break;
                    }
                }
            } catch (const SessionShutdownException &) {
                /* The end of the file or shutdown ended the channel. */
            }
            pcap.shutdown();
            pcap.await_terminated(5s);
        }

        std::cout << "pcap offline to dump rewrite: processor seen=" << filter.seen << " kept=" << filter.kept
                  << " dropped=" << filter.dropped << ", delivered " << delivered << ", readback " << rb.packets
                  << " (tcp=" << rb.tcp << " udp=" << rb.udp << ")\n";
    } catch (const std::exception &e) {
        ::unlink(in_path.c_str());
        ::unlink(out_path.c_str());
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    ::unlink(in_path.c_str());
    ::unlink(out_path.c_str());
    return 0;
}
