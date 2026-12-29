/*
 * Sly Technologies SDK - example ex844: port selection with PortFilter (C++)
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
 * Lists the ports of a PcapWorks session as PortInfo values with their
 * canonical L2FrameType names, then selects ports with the PortFilter DSL:
 * ethernet().up().not_loopback(), loopback(), matching() with a glob,
 * l2_type(), first(), first(count), and nth(). The example only lists ports,
 * so it needs neither capture permission nor root.
 *
 * Start here
 * ----------
 * main()   lists ports and prints the ports selected by each PortFilter
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/networks/port_filter.hpp>
 * c/ex844_pcap_port_filter.c
 */


#include <cstdint>
#include <iomanip>
#include <iostream>
#include <exception>
#include <optional>
#include <string>
#include <vector>

#include <sly/networks/pcap.hpp>
#include <sly/protocol/core/l2_frame_type.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;

namespace {

void print_ports(const char *label, const std::vector<PortInfo> &ports)
{
    std::cout << std::left << std::setw(44) << label << ' ' << ports.size() << " port(s)";
    for (const PortInfo &p : ports) {
        std::cout << ' ' << p.name();
    }
    std::cout << '\n';
}

} /* namespace */

int main()
{
    try {
        PcapWorks pcap("pcap-port-filter");
        std::vector<PortInfo> ports = pcap.ports();
        std::cout << "pcap ports: " << ports.size() << '\n';
        for (const PortInfo &p : ports) {
            std::cout << "  port " << p.port_id() << ' ' << std::left << std::setw(16) << p.name()
                      << " l2=" << std::setw(12) << p.l2_name() << ' ' << (p.is_up() ? "up" : "down")
                      << (p.is_loopback() ? " loopback" : "")
                      << ((p.flags() & SLY_PCAP_PORT_F_OFFLINE) != 0u ? " offline" : "") << " mac=";
            if (p.has_mac_address()) {
                std::cout << p.mac_address();
            } else {
                std::cout << '-';
            }
            std::cout << '\n';
        }

        print_ports("all()", PortFilter::all().apply(ports));
        print_ports("ethernet().up().not_loopback()", PortFilter::ethernet().up().not_loopback().apply(ports));
        print_ports("loopback()", PortFilter::all().loopback().apply(ports));
        print_ports("matching(\"lo*\")", PortFilter::matching("lo*").apply(ports));
        print_ports("l2_type(L2FrameType::Ethernet)", PortFilter::all().l2_type(L2FrameType::Ethernet).apply(ports));
        print_ports("not_loopback().first()", PortFilter::all().not_loopback().first().apply(ports));
        print_ports("first(2)", PortFilter::all().first(2u).apply(ports));
        print_ports("nth(1)", PortFilter::all().nth(1u).apply(ports));
        print_ports("ethernet() || loopback()", (PortFilter::ethernet() || PortFilter::all().loopback()).apply(ports));

        std::optional<PortInfo> chosen = pcap.port(PortFilter::ethernet().up().not_loopback());
        if (!chosen) {
            chosen = pcap.port(PortFilter::all().up());
        }
        if (chosen) {
            std::cout << "ports(PortFilter): " << pcap.ports(PortFilter::ethernet().up().not_loopback()).size()
                      << " ethernet up non-loopback, chosen '" << chosen->name() << "'\n";
        }
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
