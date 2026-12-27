/*
 * Sly Technologies SDK - example ex871: Napatech transmit and capture loopback (C++)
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
 * Sends a small batch of Ethernet / IPv4 / UDP frames out of one Napatech
 * port and receives them on the Napatech port connected to it by a cable
 * loop. By default the frames go out of nt0 and arrive on nt4. A Transmit
 * on the transmit port sends frames built with WireFrames::udp(), and a
 * Capture on the receive port delivers the received frames to a
 * PacketChannel. Each received frame is dissected and printed with its
 * 1-based frame number, length and IPv4 addresses and UDP ports.
 *
 * This example needs Napatech hardware with a cable loop between the two
 * ports and a running NTAPI service.
 *
 * Usage: ex871_napatech_loopback [tx-port] [rx-port]
 *   tx-port   Napatech transmit port name (default: nt0)
 *   rx-port   Napatech receive port name (default: nt4)
 *
 * Start here
 * ----------
 * main()   transmits frames on the transmit port and prints the frames
 *          received on the receive port
 *
 * See also
 * --------
 * <sly/networks/napatech.hpp>
 * <sly/protocol/core/wire_frames.hpp>
 * c/ex871_napatech_loopback.c
 */

#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

#include <sly/networks/napatech.hpp>
#include <sly/protocol/core/wire_frames.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

int main(int argc, char **argv)
{
    using sly::networks::Capture;
    using sly::networks::Packet;
    using sly::networks::PacketChannel;
    using sly::networks::Transmit;
    using sly::networks::napatech::NapatechSettings;
    using sly::networks::napatech::NapatechWorks;
    using sly::protocol::WireFrames;
    using sly::protocol::tcpip::Ip4;
    using sly::protocol::tcpip::Udp;

    constexpr std::uint32_t frame_count = 4u;
    const char *tx_port = argc > 1 ? argv[1] : "nt0";
    const char *rx_port = argc > 2 ? argv[2] : "nt4";

    NapatechSettings settings;
    settings.enable_packet_dissector(true);

    try {
        NapatechWorks session("ex871", settings);

        PacketChannel rx = session.packet_channel("rx");
        Capture cap = session.capture("cap", rx_port).assign_to(rx).apply();
        PacketChannel tx_ch = session.packet_channel("tx");
        Transmit tx = session.transmit("tx").ports(tx_port).assign_to(tx_ch).apply();

        for (std::uint32_t i = 0u; i < frame_count; i++) {
            std::vector<std::uint8_t> frame =
                WireFrames::udp(5000u, static_cast<std::uint16_t>(9000u + i), static_cast<std::uint8_t>(i), 64u, 64u, 30u);
            Packet &p = tx_ch.get();
            std::memcpy(p.data(), frame.data(), frame.size());
            p.descriptor().set_length(static_cast<std::uint32_t>(frame.size()));
            tx_ch.release(p);
        }
        std::cout << "ex871: transmitted " << frame_count << " frames on " << tx_port << '\n';

        for (std::uint32_t i = 0u; i < frame_count; i++) {
            Packet &p = rx.get();
            Ip4 ip4;
            Udp udp;
            std::cout << "  frame " << p.frame_number() << ": length=" << p.length();
            if (p.has_header(ip4) && p.has_header(udp)) {
                std::cout << ' ' << ip4.src_address().to_string() << ':' << udp.src_port() << " -> "
                          << ip4.dst_address().to_string() << ':' << udp.dst_port();
            }
            std::cout << '\n';
            rx.release(p);
        }
        std::cout << "ex871: received " << frame_count << " frames on " << rx_port << '\n';

        tx.shutdown();
        cap.shutdown();
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "ex871: " << e.what() << '\n';
        return 1;
    }
}
