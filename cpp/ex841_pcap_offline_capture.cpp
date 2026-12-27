/*
 * Sly Technologies SDK - example ex841: libpcap offline capture and descriptors (C++)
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
 * Writes four synthetic frames to a temporary .pcap file with PcapDump, opens
 * that file as a read-only offline port via pcap.open_offline(), captures
 * every packet until clean EOF, and inspects both native_descriptor()
 * (PCAP_PADDED) and descriptor() (TYPE2) on each packet.
 *
 * Start here
 * ----------
 * main()   writes a .pcap file, reads it back offline, and inspects descriptors
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/protocol/core/descriptor/descriptor.hpp>
 * c/ex841_pcap_offline_capture.c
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
#include <sly/protocol/core/descriptor/descriptor.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;
using namespace sly::networks::sim;
using sly::protocol::PacketDescriptor;

namespace {

constexpr std::uint32_t FRAME_COUNT = 4u;
constexpr std::uint64_t TS_BASE = 1700000000000000000ull;

} /* namespace */

int main()
{
    const std::string path = "/tmp/sly_cpp_ex841_" + std::to_string(::getpid()) + ".pcap";
    try {
        /* 1. Write a deterministic temporary .pcap file with nanosecond timestamps. */
        {
            PcapDump dump = PcapDump::open(path, PcapDatalink::Ethernet);
            for (std::uint32_t i = 0; i < FRAME_COUNT; i++) {
                std::vector<std::uint8_t> frame =
                    SimFrames::udp(static_cast<std::uint16_t>(6000u + i), 6001u,
                                   static_cast<std::uint8_t>(i), 64u, 60u, 30u);
                std::uint32_t wire = (i == FRAME_COUNT - 1u)
                                         ? static_cast<std::uint32_t>(frame.size() + 40u)
                                         : static_cast<std::uint32_t>(frame.size());
                dump.write(std::span<const std::uint8_t>(frame.data(), frame.size()),
                           TS_BASE + static_cast<std::uint64_t>(i) * 1000000000ull + 123ull,
                           wire);
            }
            dump.close();
        }

        /* 2. Open PcapWorks and attach the .pcap file as a read-only offline port. */
        PcapWorks pcap("pcap-offline-capture");
        SystemPort port = pcap.open_offline(path);

        PacketChannel ch = pcap.packet_channel("rx-offline");
        Capture cap = pcap.capture("cap-offline", port).assign_to(ch).apply();

        /* 3. Read packets until clean EOF and inspect both descriptors. */
        std::uint32_t got = 0u;
        bool eof_seen = false;
        /* Block in get() until a packet arrives; the end of the file ends the channel. */
        try {
            while (ch.is_active()) {
                Packet &pkt = ch.get();

                PacketDescriptor d = pkt.descriptor();

                if (pkt.has_native_descriptor() && got < FRAME_COUNT) {
                    std::cout << "  #" << (got + 1u)
                              << " native[type=" << pkt.native_descriptor_type()
                              << " len=" << pkt.native_descriptor_length() << ']'
                              << "  sly[type=" << d.type()
                              << " ts=" << d.timestamp().value()
                              << " cap=" << d.length() << " wire=" << d.wire_length() << "]\n";
                }

                ch.release(pkt);
                got++;
            }
        } catch (const SessionShutdownException &) {
            eof_seen = true;
        }

        pcap.shutdown();
        pcap.await_terminated(std::chrono::seconds(5));
        std::cout << "pcap offline capture: " << got << " packets (EOF=" << (eof_seen ? 1 : 0) << ")\n";
    } catch (const std::exception &e) {
        ::unlink(path.c_str());
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    ::unlink(path.c_str());
    return 0;
}
