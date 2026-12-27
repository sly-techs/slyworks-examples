/*
 * Sly Technologies SDK - C++ example ex820: manual on-demand packet dissection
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
 * Demonstrates hot-path capture using lightweight TYPE1 descriptors (packet
 * dissector disabled), followed by manual on-demand dissection in user code.
 * Each packet arrives with a 16-byte TYPE1 descriptor and no header table.
 * When user code chooses to inspect a packet, it attaches a 32-byte TYPE2
 * descriptor, runs the registered "tcpip" PacketDissector, verifies full
 * header access (Ethernet, Ip4, Udp/Tcp), and prints p.to_text(Detail::SUMMARY).
 *
 * Backend use cases
 * -----------------
 * - High-rate capture / filtering pipelines that keep the RX hot path on
 *   lightweight TYPE1 descriptors and dissect only selected packets on demand
 *   (e.g., anomaly inspection, sampling, or control-plane punt).
 * - Identical C++ code runs against SimWorks, PcapWorks, DpdkWorks, or
 *   NapatechWorks by swapping the runtime class and port handle.
 *
 * Start here
 * ----------
 * main()  capture with TYPE1 -> attach TYPE2 -> dissect -> inspect + SUMMARY
 *
 * See also
 * --------
 * <sly/protocol/core/stack/packet_dissector.hpp>
 * c/ex820_manual_dissection.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <string>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>
#include <sly/protocol/core/descriptor/descriptor.hpp>
#include <sly/protocol/core/stack/packet_dissector.hpp>
#include <sly/protocol/core/text.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::tcpip;
using sly::common::text::Detail;

namespace {

constexpr std::uint32_t kFrameCount = 2;

} /* namespace */

int main()
{
    try {
        /* 1. Open SimWorks with the packet dissector disabled and configure TYPE1 capture. */
        SimWorks sim("manual-dissection", SimSettings().enable_packet_dissector(false));
        VirtualPort sim0 = sim.create_virtual_port("sim0");
        PacketChannel channel = sim.packet_channel("rx-0");
        Capture capture = sim.capture("cap", sim0)
                              .assign_to(channel)
                              .descriptor_type(DescriptorType::Type1)
                              .apply();

        PacketDissector dissector = DissectorRegistry::find_by_name("tcpip");
        if (!dissector.valid()) {
            std::cerr << "tcpip PacketDissector not found\n";
            return 1;
        }

        /* 2. Send one UDP frame and one TCP frame into sim0. */
        sim.send(sim0, SimFrames::udp(5000, 53, 18, 60, 43, 64));
        sim.send(sim0, SimFrames::tcp(44000, 443, 16, 2, 64, 2));

        /* 3. Receive raw TYPE1 packets, attach a TYPE2 descriptor, and dissect on demand. */
        Ethernet eth;
        Udp udp;
        Tcp tcp;
        std::uint32_t count = 0;

        while (count < kFrameCount && channel.is_active()) {
            Packet &p = channel.get();
            count++;

            /* Hot path: the packet arrives with a TYPE1 descriptor and no recorded headers. */
            std::cout << '#' << count << ": descriptor TYPE"
                      << (p.descriptor().type() == DescriptorType::Type1 ? 1 : 2)
                      << ", Ethernet recorded before dissection: " << (p.has_header(eth) ? "yes" : "no") << '\n';

            /* On-demand dissection: attach a TYPE2 descriptor and run the PacketDissector. */
            Type2Descriptor d2;
            p.set_descriptor(d2);
            p.descriptor().set_length(p.length());
            dissector.dissect(p);

            if (p.has_header(udp)) {
                std::cout << "    UDP destination port " << udp.dst_port() << '\n';
            } else if (p.has_header(tcp)) {
                std::cout << "    TCP destination port " << tcp.dst_port() << '\n';
            }

            std::cout << "    " << p.to_text(Detail::SUMMARY).str() << '\n';

            channel.release(p);
        }

        sim.shutdown();
        sim.await_terminated(std::chrono::seconds(5));
        std::cout << "manual dissection: " << count << " frames\n";
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
