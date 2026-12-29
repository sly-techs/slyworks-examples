/*
 * Sly Technologies SDK - example ex843: live capture to a pcap dump (C++)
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
 * Opens a live libpcap capture on a host device and writes every captured
 * packet to a .pcap file with PcapDump::write(pkt). Usage:
 * [iface] [out.pcap] [max_packets]. Without an interface the first link-up
 * non-loopback live port is used, selected with PortFilter. An interface name
 * given as the first argument selects that port when it exists, through
 * PortFilter::match_if_present(); the output file
 * defaults to /tmp/sly_live_capture.pcap and the limit to 10 packets. The capture
 * stops after max_packets packets or after 2 seconds, whichever comes first.
 *
 * Start here
 * ----------
 * main()   selects a live port, captures packets, and writes them to a .pcap file
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * c/ex843_pcap_live_to_dump.c
 */

#include <charconv>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <exception>
#include <optional>
#include <string>
#include <string_view>

#include <sly/common/error.h>
#include <sly/networks/pcap.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;

namespace {

constexpr const char *DEFAULT_OUT_PATH = "/tmp/sly_live_capture.pcap";
constexpr std::uint32_t DEFAULT_MAX_PACKETS = 10u;

/*
 * Selects the default live port with PortFilter: the first link-up
 * non-loopback live port, then the first link-up live port, then the first
 * port.
 */
std::optional<SystemPort> select_default_port(PcapWorks &pcap, std::string_view device)
{
    const PortFilter named = PortFilter::match_if_present(device);
    const PortFilter live = PortFilter::all().with_flags(SLY_PCAP_PORT_F_OFFLINE).negate();
    if (auto port = pcap.system_port(named && PortFilter::ethernet().up().not_loopback() && live)) {
        return port;
    }
    if (auto port = pcap.system_port(named && live.up())) {
        return port;
    }
    return pcap.system_port(named && PortFilter::all());
}

} /* namespace */

int main(int argc, char **argv)
{
    if (argc > 4) {
        std::cerr << "usage: " << argv[0] << " [iface] [out.pcap] [max_packets]\n";
        return 2;
    }
    const std::string out_path = argc > 2 ? argv[2] : DEFAULT_OUT_PATH;
    std::uint32_t max_packets = DEFAULT_MAX_PACKETS;
    if (argc > 3) {
        std::string_view arg = argv[3];
        auto [end, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), max_packets);
        if (ec != std::errc() || end != arg.data() + arg.size() || max_packets == 0u) {
            std::cerr << "invalid max_packets '" << argv[3] << "'\n";
            return 2;
        }
    }

    try {
        PcapWorks pcap("pcap-live-to-dump");

        /*
         * An interface name given on the command line selects that port when
         * it exists; otherwise the default live port is used.
         */
        const std::string_view device = argc > 1 ? std::string_view(argv[1]) : std::string_view();
        std::optional<SystemPort> chosen = select_default_port(pcap, device);
        if (!chosen) {
            std::cout << "no libpcap capture devices found on this host\n";
            return 0;
        }
        const SystemPort &port = *chosen;
        const std::string iface(port.name());
        std::cout << "live capture on '" << iface << "' (port " << port.port_id() << "), up to "
                  << max_packets << " packet(s) or 2 seconds\n";

        /* Activate the live capture before creating the output file. */
        PacketChannel ch = pcap.packet_channel("rx-live");
        Capture cap = pcap.capture("cap-live", port).assign_to(ch).apply();

        L2FrameType l2 = port.l2_type();
        PcapDump dump = l2 != L2FrameType::Unknown ? PcapDump::open(out_path, port)
                                                    : PcapDump::open(out_path, L2FrameType::Ethernet);

        pcap.shutdown_after(std::chrono::seconds(2));
        std::uint32_t got = 0u;
        try {
            /* Block in get() until a packet arrives or the scheduled shutdown ends the capture. */
            while (got < max_packets) {
                Packet &pkt = ch.get();
                dump.write(pkt);
                ch.release(pkt);
                got++;
            }
        } catch (const SessionShutdownException &) {
            /* The end of the file or shutdown ended the channel. */
        }

        pcap.shutdown();
        /* Drain packets still queued on the channel so it can terminate cleanly. */
        while (ch.is_active()) {
            ch.release(ch.get());
        }
        pcap.await_terminated(std::chrono::seconds(5));
        dump.flush();
        std::cout << "pcap live to dump: " << dump.packet_count() << " packet(s), " << dump.byte_count()
                  << " byte(s) written to " << out_path << '\n';
        dump.close();
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
