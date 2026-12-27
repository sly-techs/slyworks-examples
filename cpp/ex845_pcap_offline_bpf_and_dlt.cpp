/*
 * Sly Technologies SDK - example ex845: offline pcap with a BPF filter and DLT selection (C++)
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
 * Writes three TCP and two UDP frames to a temporary .pcap file, then reads
 * it offline four times: with the link-layer type detected from the file
 * header, with an explicit PcapDatalink::Ethernet override, with the portable
 * packet filter PacketFilter::of().ip4().tcp() set on the Capture builder,
 * and with the native BPF filter "tcp" as a per-capture backend option.
 * Each capture runs a ProtocolStack (Ethernet, IPv4, TCP, UDP) and the
 * example checks the dissected TCP and UDP counts. The temporary file is
 * removed at the end, and no root permission is needed.
 *
 * Start here
 * ----------
 * main()   reads an offline .pcap with DLT auto-detection, a DLT override, a packet filter, and a BPF filter
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/protocol/core/packet_filter.hpp>
 * <sly/protocol/core/stack/protocol_stack.hpp>
 * c/ex845_pcap_offline_bpf_and_dlt.c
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
#include <sly/protocol/core/packet_filter.hpp>
#include <sly/protocol/core/stack/protocol_stack.hpp>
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

struct Counts {
    std::uint32_t packets = 0u;
    std::uint32_t tcp = 0u;
    std::uint32_t udp = 0u;
};

/* Reads the offline port to its end and counts TCP and UDP packets. */
Counts read_offline(PcapWorks &pcap, const Port &port, const char *label,
                    const PcapCaptureOptions *options = nullptr,
                    const PacketFilter *filter = nullptr)
{
    Counts c;
    PacketChannel ch = pcap.packet_channel((std::string("rx-") + label).c_str());
    ProtocolStack stack;
    Capture::Builder cb = pcap.capture("cap-" + std::string(label), port);
    cb.assign_to(ch).using_stack(stack);
    if (filter != nullptr) {
        /* Portable packet filter. The builder keeps its own copy of *filter. */
        cb.filter(*filter);
    }
    if (options != nullptr) {
        /* Native per-capture BPF filter, applied in configure order when the capture opens. */
        cb.configure(*options);
    }
    Capture cap = cb.apply();
    /* Block in get() until a packet arrives; the end of the file ends the channel. */
    try {
        while (ch.is_active()) {
            Packet &p = ch.get();
            Tcp tcp;
            Udp udp;
            bool has_tcp = p.has_header(tcp);
            bool has_udp = p.has_header(udp);
            c.tcp += has_tcp ? 1u : 0u;
            c.udp += has_udp ? 1u : 0u;
            std::cout << "  " << label << " #" << (c.packets + 1u) << ' ' << p.length() << " B  "
                      << (has_tcp ? "TCP" : (has_udp ? "UDP" : "other")) << '\n';
            ch.release(p);
            c.packets++;
            if (c.packets == 5u) {
                break;
            }
        }
    } catch (const SessionShutdownException &) {
        /* The end of the file or shutdown ended the channel. */
    }
    return c;
}

} /* namespace */

int main()
{
    const std::string path = "/tmp/sly_cpp_ex845_" + std::to_string(::getpid()) + ".pcap";
    try {
        tcpip::register_stack_layers();

        /* 1. Write three TCP and two UDP frames to a temporary .pcap file. */
        const std::vector<std::vector<std::uint8_t>> frames = {
            SimFrames::tcp(41000u, 8080u, 16u, 10u, 64u, 1u),
            SimFrames::udp(6000u, 6001u, 1u, 64u, 60u, 30u),
            SimFrames::tcp(41001u, 8080u, 16u, 11u, 64u, 2u),
            SimFrames::udp(6002u, 6003u, 2u, 64u, 68u, 30u),
            SimFrames::tcp(41002u, 8080u, 16u, 12u, 64u, 3u),
        };
        {
            PcapDump dump = PcapDump::open(path, PcapDatalink::Ethernet);
            for (std::size_t i = 0; i < frames.size(); i++) {
                dump.write(std::span<const std::uint8_t>(frames[i].data(), frames[i].size()),
                           TS_BASE + static_cast<std::uint64_t>(i) * 1000000000ull);
            }
            dump.close();
        }

        /* 2. Link-layer type detected from the file header. */
        PcapSettings settings;
        settings.enable_packet_dissector(true);
        PcapWorks pcap("pcap-bpf-dlt", settings);
        SystemPort p_auto = pcap.open_offline(path);
        std::cout << "auto DLT: l2=" << p_auto.l2_name() << " ethernet=" << (p_auto.is_ethernet() ? "yes" : "no") << '\n';
        Counts a = read_offline(pcap, p_auto, "auto");

        /* 3. Explicit PcapDatalink override of the same file. */
        SystemPort p_ovr = pcap.open_offline(path, PcapDatalink::Ethernet);
        std::cout << "override DLT: l2=" << p_ovr.l2_name() << " ethernet=" << (p_ovr.is_ethernet() ? "yes" : "no") << '\n';
        Counts o = read_offline(pcap, p_ovr, "override");

        pcap.shutdown();
        pcap.await_terminated(5s);

        /* 4. Portable packet filter PacketFilter::of().ip4().tcp() on the Capture builder. */
        PcapSettings flt_settings;
        flt_settings.enable_packet_dissector(true);
        PcapWorks flt_pcap("pcap-filter", flt_settings);
        SystemPort p_flt = flt_pcap.open_offline(path);
        const PacketFilter tcp_filter = PacketFilter::of().ip4().tcp();
        std::cout << "packet filter: bpf \"" << tcp_filter.to_bpf() << "\"\n";
        Counts f = read_offline(flt_pcap, p_flt, "filter-tcp", nullptr, &tcp_filter);
        flt_pcap.shutdown();
        flt_pcap.await_terminated(5s);

        /* 5. Native BPF filter "tcp" as a per-capture option on the Capture builder. */
        PcapSettings bpf_settings;
        bpf_settings.enable_packet_dissector(true);
        PcapWorks bpf_pcap("pcap-bpf", bpf_settings);
        SystemPort p_bpf = bpf_pcap.open_offline(path);
        const PcapCaptureOptions bpf_tcp = bpf_pcap.capture_options().bpf_filter("tcp");
        Counts b = read_offline(bpf_pcap, p_bpf, "bpf-tcp", &bpf_tcp);
        bpf_pcap.shutdown();
        bpf_pcap.await_terminated(5s);

        std::cout << "pcap offline bpf and dlt: auto " << a.packets << " (tcp=" << a.tcp << " udp=" << a.udp
                  << "), override " << o.packets << " (tcp=" << o.tcp << " udp=" << o.udp
                  << "), filter ip4().tcp() " << f.packets << " (tcp=" << f.tcp << " udp=" << f.udp
                  << "), bpf \"tcp\" " << b.packets << " (tcp=" << b.tcp << " udp=" << b.udp << ")\n";
    } catch (const std::exception &e) {
        ::unlink(path.c_str());
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    ::unlink(path.c_str());
    return 0;
}
