/*
 * Sly Technologies SDK - example ex801: basic packet capture (C++)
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
 * Opens SimWorks with the packet dissector enabled, creates a VirtualPort, sends
 * sample Ethernet/IPv4/TCP frames into it, and reads them on the calling
 * thread with a PacketIterator. Each frame is dissected and its Ethernet,
 * IPv4, TCP, and Payload fields are printed using built-in address types.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sim.send() frame delivery. The same capture and dissection code
 * (minus simulation frame injection) runs unchanged on PcapWorks, DpdkWorks,
 * and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   opens SimWorks, captures frames on a VirtualPort, and prints fields
 *
 * See also
 * --------
 * <sly/networks/sim.hpp>
 * <sly/networks.hpp>
 * cpp/ex802_packet_text_format.cpp
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>

#include <sly/networks/sim.hpp>
#include <sly/protocol/core/payload/payload.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using sly::protocol::Payload;
using sly::protocol::tcpip::Ethernet;
using sly::protocol::tcpip::Ip4;
using sly::protocol::tcpip::Tcp;

namespace {

constexpr std::uint32_t kFrameCount = 4;

} /* namespace */

int main()
{
    try {
        /*
         * Constructing a session does not check versions. An application that
         * wants the check calls require_compatible_version() itself. With no
         * argument it uses the SLY_VERSION of the headers it was built with,
         * and it throws IncompatibleVersion on a mismatch.
         */
        require_compatible_version();

        /* 1. Open SimWorks with the packet dissector enabled and create a VirtualPort. */
        SimWorks sim("basic-capture", SimSettings().enable_packet_dissector(true));
        VirtualPort sim0 = sim.create_virtual_port("sim0");

        /* 2. Open a PacketIterator directly on VirtualPort sim0 and send sample frames. */
        std::cout << "basic capture on backend '" << sim.backend_name() << "'\n";
        std::uint32_t count = 0;
        std::uint64_t bytes = 0;
        {
            PacketIterator iter = sim.packet_iterator(sim0).apply();
            for (std::uint32_t i = 0; i < kFrameCount; i++) {
                sim.send(sim0, SimFrames::tcp(static_cast<std::uint16_t>(40000 + i), 443, 16,
                                              static_cast<std::uint8_t>(10 + i), 64,
                                              static_cast<std::uint8_t>(i)));
            }

            /* 3. Iterate packets on the calling thread and print the dissected headers. */
            Ethernet eth;
            Ip4 ip4;
            Tcp tcp;
            Payload payload;

            for (Packet &p : iter) {
                count++;
                bytes += p.length();

                if (p.has_header(eth) && p.has_header(ip4) && p.has_header(tcp)) {
                    p.has_header(payload);
                    std::cout << '#' << count << ' ' << p.length() << " bytes  "
                              << eth.src().to_string() << " -> " << eth.dst().to_string() << "  "
                              << ip4.src_address().to_string() << ':' << tcp.src_port() << " -> "
                              << ip4.dst_address().to_string() << ':' << tcp.dst_port()
                              << "  ttl=" << static_cast<unsigned>(ip4.ttl())
                              << " payload=" << payload.length() << " B\n";
                }
                if (count == kFrameCount) {
                    break;
                }
            }
        }

        /* 4. Shut SimWorks down and report the port counters. */
        sim.shutdown();
        sim.await_terminated(std::chrono::seconds(5));

        std::cout << "basic capture: " << count << " packets, " << bytes << " bytes (rx="
                  << sim0.stats().rx_packets() << ")\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
