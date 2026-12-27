/*
 * Sly Technologies SDK - example ex807: packet descriptors and payload views (C++)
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
 * Demonstrates PacketDescriptor and Payload operations on a packet captured
 * from a VirtualPort: attaching a TYPE2 descriptor, setting length and
 * timestamp, recording headers with add_header(), binding header and Payload
 * views (has_header(payload), udp.payload(payload), p.payload(payload)), and
 * configuring TX routing fields (TX port, TX enabled, TX ignore).
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SimMode::Sink     : generates frames from a template / counting TX sink
 *   - SimMode::Loopback : TX-to-RX bounded in-memory ring
 *   - SimMode::Playlist : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sim.send() frame delivery. The same descriptor and payload APIs
 * work identically on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   captures one frame and exercises PacketDescriptor and Payload APIs
 *
 * See also
 * --------
 * <sly/protocol/core/descriptor/descriptor.hpp>
 * <sly/protocol/core/payload/payload.hpp>
 * c/ex807_packet_descriptors.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>

#include <sly/common/time/timestamp.hpp>
#include <sly/networks/sim.hpp>
#include <sly/protocol/core/descriptor/descriptor.hpp>
#include <sly/protocol/core/payload/payload.hpp>
#include <sly/protocol/core/protocol_ids.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using sly::common::Timestamp;
using sly::common::TimestampUnit;
using sly::protocol::Payload;
using sly::protocol::ProtocolId;
using sly::protocol::Type2Descriptor;
using sly::protocol::tcpip::Ethernet;
using sly::protocol::tcpip::Ip4;
using sly::protocol::tcpip::Udp;

int main()
{
    try {
        /* 1. Open SimWorks, create a VirtualPort, and send one UDP frame. */
        SimWorks sim("packet-descriptors");
        VirtualPort sim0 = sim.create_virtual_port("sim0");

        {
            PacketIterator iter = sim.packet_iterator(sim0).apply();
            sim.send(sim0, SimFrames::udp(6000, 6001, 7, 64, 60, 30));

            auto it = iter.begin();
            if (it == iter.end()) {
                std::cerr << "no packet captured\n";
                return 1;
            }
            Packet &p = *it;

            /* 2. Attach a TYPE2 descriptor and set its length and timestamp. */
            Type2Descriptor d2;
            p.set_descriptor(d2);
            auto d = p.descriptor();
            d.set_length(p.length());
            d.set_timestamp(Timestamp(1700000000123456789LL, TimestampUnit::EPOCH_NANO));
            std::cout << "captured " << p.length() << " bytes, timestamp " << d.timestamp().value() << " ns\n";

            /* 3. Record the Ethernet, IPv4, and UDP headers and bind header and payload views. */
            Ethernet eth;
            Ip4 ip4;
            Udp udp;
            Payload trailing_payload;
            Payload udp_payload;
            Payload full_payload;

            d.clear_headers();
            d.add_header(ProtocolId::Ethernet, 0, 14);
            d.add_header(ProtocolId::Ipv4, 14, 20);
            d.add_header(ProtocolId::Udp, 34, 8);

            p.has_header(eth);
            p.has_header(trailing_payload);
            p.payload(full_payload);

            if (p.has_header(ip4) && p.has_header(udp)) {
                udp.payload(udp_payload);
                std::cout << "IPv4 " << ip4.src_address().to_string() << " -> " << ip4.dst_address().to_string()
                          << " TTL " << static_cast<unsigned>(ip4.ttl())
                          << ", UDP " << udp.src_port() << " -> " << udp.dst_port()
                          << ", payload " << udp_payload.length() << " B (trailing " << trailing_payload.length()
                          << " B, full " << full_payload.length() << " B)\n";
            }

            /* 4. Rebuild the header list with only Ethernet and IPv4. */
            d.clear_headers();
            d.add_header(ProtocolId::Ethernet, 0, 14);
            d.add_header(ProtocolId::Ipv4, 14, 20);
            std::cout << "after rebuild: IPv4 recorded " << (p.has_header(ip4) ? "yes" : "no")
                      << ", UDP recorded " << (p.has_header(udp) ? "yes" : "no") << '\n';

            /* 5. Set and read the transmit routing fields of the descriptor. */
            d.set_tx_port(1);
            d.set_tx_enabled(true);
            std::cout << "TX port " << static_cast<unsigned>(d.tx_port()) << ", TX enabled " << (d.tx_enabled() ? "yes" : "no")
                      << ", TX ignore " << (d.tx_ignore() ? "yes" : "no") << '\n';
            d.set_tx_ignore(true);
            std::cout << "TX ignore set: " << (d.tx_ignore() ? "yes" : "no") << '\n';
        }

        sim.shutdown();
        sim.await_terminated(std::chrono::seconds(5));
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
