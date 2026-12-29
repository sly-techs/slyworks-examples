/*
 * Sly Technologies SDK - example ex872: Napatech live capture (C++)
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
 * Captures and dissects live frames on one Napatech port, nt4 by default.
 * A Capture on the port delivers frames zero-copy from NTAPI network
 * buffers to a PacketChannel. The example reads a small number of frames
 * from the channel, prints each one's 1-based frame number, length and
 * IPv4, UDP or TCP addresses and ports, and releases it.
 *
 * This example needs Napatech hardware and a running NTAPI service.
 *
 * Usage: ex872_napatech_live_capture [port] [count]
 *   port    Napatech port name (default: nt4)
 *   count   number of frames to capture (default: 10)
 *
 * Start here
 * ----------
 * main()   captures frames on the Napatech port and prints them
 *
 * See also
 * --------
 * <sly/networks/napatech.hpp>
 * c/ex872_napatech_live_capture.c
 */

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string_view>
#include <string>

#include <sly/networks/napatech.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

int main(int argc, char **argv)
{
    using sly::networks::Capture;
    using sly::networks::Packet;
    using sly::networks::PacketChannel;
    using sly::networks::PortFilter;
    using sly::networks::PortInfo;
    using sly::networks::napatech::NapatechSettings;
    using sly::networks::napatech::NapatechWorks;
    using sly::protocol::tcpip::Ip4;
    using sly::protocol::tcpip::Tcp;
    using sly::protocol::tcpip::Udp;

    const std::string_view device = argc > 1 ? std::string_view(argv[1]) : std::string_view();
    const std::uint32_t count = argc > 2 ? static_cast<std::uint32_t>(std::strtoul(argv[2], nullptr, 10)) : 10u;

    NapatechSettings settings;
    settings.enable_packet_dissector(true);

    try {
        NapatechWorks session("ex872", settings);

        /*
         * A port name given on the command line selects that port when it
         * exists, through match_if_present; otherwise the default port nt4 is used.
         */
        const PortFilter filter = PortFilter::match_if_present(device) && PortFilter::names({"nt4"});
        const std::optional<PortInfo> chosen = session.port(filter);
        const std::string port = chosen ? std::string(chosen->name()) : std::string("nt4");

        PacketChannel rx = session.packet_channel("rx");
        Capture cap = session.capture("cap", port.c_str()).assign_to(rx).apply();
        std::cout << "ex872: capturing " << count << " frames on " << port << '\n';

        for (std::uint32_t i = 0u; i < count; i++) {
            Packet &p = rx.get();
            Ip4 ip4;
            Udp udp;
            Tcp tcp;
            std::cout << "  frame " << p.frame_number() << ": length=" << p.length();
            if (p.has_header(ip4)) {
                if (p.has_header(udp)) {
                    std::cout << " UDP " << ip4.src_address().to_string() << ':' << udp.src_port() << " -> "
                              << ip4.dst_address().to_string() << ':' << udp.dst_port();
                } else if (p.has_header(tcp)) {
                    std::cout << " TCP " << ip4.src_address().to_string() << ':' << tcp.src_port() << " -> "
                              << ip4.dst_address().to_string() << ':' << tcp.dst_port();
                } else {
                    std::cout << " IPv4 " << ip4.src_address().to_string() << " -> " << ip4.dst_address().to_string();
                }
            }
            std::cout << '\n';
            rx.release(p);
        }

        cap.shutdown();
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "ex872: " << e.what() << '\n';
        return 1;
    }
}
