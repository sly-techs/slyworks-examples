/*
 * Sly Technologies SDK - example ex840: libpcap devices and pcap dump (C++)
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
 * Opens a PcapWorks session, enumerates host capture devices with
 * pcap.ports(), and writes four synthetic Ethernet frames into a temporary
 * .pcap file with PcapDump, reporting packet_count() and byte_count() before
 * removing the temporary file.
 *
 * Start here
 * ----------
 * main()   enumerates libpcap devices and writes a temporary .pcap file
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/networks/sim_frames.hpp>
 * c/ex840_pcap_devices_and_dump.c
 */

#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <exception>
#include <span>
#include <string>
#include <unistd.h>
#include <vector>

#include <sly/networks/pcap.hpp>
#include <sly/networks/sim_frames.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;
using namespace sly::networks::sim;

int main()
{
    const std::string path = "/tmp/sly_cpp_ex840_" + std::to_string(::getpid()) + ".pcap";
    try {
        /* 1. Open PcapWorks. */
        PcapWorks pcap("pcap-devices-dump");
        auto ports = pcap.ports();
        std::cout << "pcap backend '" << pcap.backend_name() << "': " << ports.size() << " host device(s)\n";
        for (std::size_t i = 0; i < ports.size() && i < 8u; i++) {
            const std::string name(ports[i].name());
            std::cout << "  port[" << i << "] name='" << name << "' flags=0x" << std::hex << ports[i].flags()
                      << std::dec << " mac=";
            if (ports[i].has_mac_address()) {
                std::cout << ports[i].mac_address();
            } else {
                std::cout << '-';
            }
            std::cout << '\n';
        }

        /* 2. Write synthetic Ethernet frames into a temporary .pcap file. */
        const std::vector<std::vector<std::uint8_t>> frames = {
            SimFrames::tcp(40000u, 443u, 16u, 10u, 64u, 1u),
            SimFrames::udp(5000u, 5001u, 2u, 64u, 60u, 20u),
            SimFrames::dns(nullptr, nullptr, 49153u, 53u, "example.com", 0xFFFFu),
            SimFrames::http_get(nullptr, nullptr, 50000u, "example.com", "/"),
        };

        {
            PcapDump dump = PcapDump::open(path, PcapDatalink::Ethernet);
            const std::uint64_t ts_base = 1700000000000000000ull;
            for (std::size_t i = 0; i < frames.size(); i++) {
                dump.write(std::span<const std::uint8_t>(frames[i].data(), frames[i].size()),
                           ts_base + static_cast<std::uint64_t>(i) * 1000000000ull);
            }
            dump.flush();
            std::cout << "pcap dump: " << dump.packet_count() << " packets, " << dump.byte_count()
                      << " bytes written\n";
            dump.close();
        }

        pcap.shutdown();
        pcap.await_terminated(std::chrono::seconds(5));
    } catch (const std::exception &e) {
        ::unlink(path.c_str());
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    ::unlink(path.c_str());
    return 0;
}
