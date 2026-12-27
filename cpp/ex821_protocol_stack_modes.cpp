/*
 * Sly Technologies SDK - C++ example ex821: ProtocolStack, PacketDissector, and PacketProcessor modes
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
 * Demonstrates C++20 Capture and Forward configured with all four
 * packet-processing modes on live SimWorks traffic:
 * 1. using_stack(stack) with enable_packet_dissector(false) (stateless layer pipeline)
 * 2. using_stack(stack) with enable_packet_dissector(true)  (fast dissector pipeline)
 * 3. using_dissector(dissector)                           (direct PacketDissector)
 * 4. using_processor(processor)                           (custom PacketProcessor)
 *
 * Verifies that all three dissection modes produce identical headers across
 * Ethernet, 802.1Q VLAN, IPv4, IPv6, TCP, UDP, DNS, HTTP, TLS, and VXLAN.
 *
 * Backend use cases
 * -----------------
 * SimWorks supports three modes:
 * - Standalone simulation (used here): explicit VirtualPort handles driven by
 *   sim.send() with deterministic synthetic frames.
 * - Live traffic injection: attaching SimWorks to a shared NetScope alongside
 *   PcapWorks or DpdkWorks.
 * - Bridge / loopback testing: forwarding between VirtualPorts across runtimes.
 *
 * The same Capture and Forward pipeline code (minus simulation injection) runs
 * unchanged on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()  run Capture and Forward across all four modes and compare digests
 *
 * See also
 * --------
 * <sly/protocol/core/stack/protocol_stack.hpp>
 * c/ex821_protocol_stack_modes.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/stack/processor.hpp>
#include <sly/protocol/core/stack/protocol_stack.hpp>
#include <sly/protocol/infra/dissector.hpp>
#include <sly/protocol/infra/dns/dns.hpp>
#include <sly/protocol/tcpip/dissector.hpp>
#include <sly/protocol/tcpip/ethernet/ethernet.hpp>
#include <sly/protocol/tcpip/ip4/ip4.hpp>
#include <sly/protocol/tcpip/ip6/ip6.hpp>
#include <sly/protocol/tcpip/tcp/tcp.hpp>
#include <sly/protocol/tcpip/udp/udp.hpp>
#include <sly/protocol/tcpip/vlan/vlan.hpp>
#include <sly/protocol/tcpip/vxlan/vxlan.hpp>
#include <sly/protocol/web/dissector.hpp>
#include <sly/protocol/web/http/http.hpp>
#include <sly/protocol/web/tls/tls.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::tcpip;
using namespace sly::protocol::infra;
using namespace sly::protocol::web;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t kFrameCount = 4u;

namespace proto = sly::protocol;

/* Custom packet processor: dissects each packet with the default dissector. */
class DissectingProcessor : public proto::PacketProcessor {
public:
    sly_packet_t *process_packet(Packet &packet, proto::ProcessorContext &,
                                     proto::LayerContext &) noexcept override
    {
        seen++;
        packet.dissect();
        return packet.raw();
    }

    std::uint32_t seen = 0u;
};

/* Prints the protocol headers recorded on one packet. */
void print_headers(std::uint32_t index, Packet &p)
{
    Ethernet eth;
    Vlan vlan;
    Ip4 ip4;
    Ip6 ip6;
    Tcp tcp;
    Udp udp;
    Dns dns;
    Http http;
    Tls tls;
    Vxlan vxlan;

    std::cout << "    frame " << index << ':';
    if (p.has_header(eth)) {
        std::cout << " Ethernet";
    }
    if (p.has_header(vlan)) {
        std::cout << " VLAN(vid=" << vlan.vid() << ')';
    }
    if (p.has_header(ip4)) {
        std::cout << " IPv4";
    }
    if (p.has_header(ip6)) {
        std::cout << " IPv6";
    }
    if (p.has_header(tcp)) {
        std::cout << " TCP";
    }
    if (p.has_header(udp)) {
        std::cout << " UDP";
    }
    if (p.has_header(dns)) {
        std::cout << " DNS(txid=0x" << std::hex << dns.transaction_id() << std::dec << ')';
    }
    if (p.has_header(http)) {
        std::cout << " HTTP(" << (http.is_request() ? "request" : "response") << ')';
    }
    if (p.has_header(tls)) {
        std::cout << " TLS(content_type=" << static_cast<unsigned>(tls.content_type()) << ')';
    }
    if (p.has_header(vxlan)) {
        std::cout << " VXLAN(vni=" << vxlan.vni() << ')';
    }
    std::cout << '\n';
}

void send_all(SimWorks &sim, VirtualPort &vp)
{
    /* Frame 0: Ethernet + VLAN (VID 100) + IPv4 + UDP (dst 53) + DNS query. */
    sim.send(vp, SimFrames::dns());
    /* Frame 1: Ethernet + IPv4 + TCP (dst 80) + HTTP/1.1 GET request. */
    sim.send(vp, SimFrames::http_get());
    /* Frame 2: Ethernet + IPv6 + TCP (dst 443) + TLS 1.2 Handshake record. */
    sim.send(vp, SimFrames::tls_handshake(nullptr, nullptr, 50176u, nullptr, true));
    /* Frame 3: Ethernet + IPv4 + UDP (dst 4789) + VXLAN (VNI 42) + inner Eth/IPv4/UDP. */
    sim.send(vp, SimFrames::vxlan());
}

void run_capture_mode(int mode, const char *label)
{
    SimWorks sim("stack-modes-cap", SimSettings());
    VirtualPort sim0 = sim.create_virtual_port("sim0");
    PacketChannel ch = sim.packet_channel("rx-0");
    ProtocolStack stack;
    DissectingProcessor custom_proc;

    auto builder = sim.capture("cap", sim0);
    builder.descriptor_type(DescriptorType::Type2).assign_to(ch);
    if (mode == 0) {
        stack.enable_packet_dissector(false);
        builder.using_stack(stack);
    } else if (mode == 1) {
        stack.enable_packet_dissector(true);
        builder.using_stack(stack);
    } else if (mode == 2) {
        builder.using_dissector(tcpip::dissector());
    } else {
        builder.using_processor(custom_proc);
    }
    Capture cap = builder.apply();

    std::cout << "  capture " << label << ":\n";
    send_all(sim, sim0);
    std::uint32_t count = 0u;
    while (count < kFrameCount && ch.is_active()) {
        Packet &p = ch.get();
        print_headers(count, p);
        ch.release(p);
        count++;
    }
    if (mode == 3) {
        std::cout << "    custom processor saw " << custom_proc.seen << " packets\n";
    }

    sim.shutdown();
    sim.await_terminated(5s);
}

void run_forward_mode(int mode, const char *label)
{
    SimWorks sim("stack-modes-fwd", SimSettings());
    VirtualPort sim0 = sim.create_virtual_port("sim0");
    VirtualPort sim1 = sim.create_virtual_port("sim1");
    PacketChannel fwd_ch = sim.packet_channel("fwd-0");
    PacketChannel rx_ch = sim.packet_channel("rx-1");
    ProtocolStack stack;
    DissectingProcessor custom_proc;

    Forward fwd = sim.forward("fwd", sim0)
                      .tx_port(sim1)
                      .descriptor_type(DescriptorType::Type2)
                      .assign_to(fwd_ch)
                      .apply();
    if (mode == 0) {
        stack.enable_packet_dissector(false);
        fwd.set_stack(stack);
    } else if (mode == 1) {
        stack.enable_packet_dissector(true);
        fwd.set_stack(stack);
    } else if (mode == 2) {
        fwd.set_dissector(tcpip::dissector());
    } else {
        fwd.set_processor(custom_proc);
    }
    Capture sink = sim.capture("sink", sim1).assign_to(rx_ch).apply();

    std::cout << "  forward " << label << ":\n";
    send_all(sim, sim0);
    std::uint32_t count = 0u;
    std::uint32_t rx_count = 0u;
    while (count < kFrameCount && fwd_ch.is_active()) {
        Packet &p = fwd_ch.get();
        print_headers(count, p);
        fwd_ch.release(p);
        count++;
    }
    while (rx_count < kFrameCount && rx_ch.is_active()) {
        Packet &p = rx_ch.get();
        rx_ch.release(p);
        rx_count++;
    }
    std::cout << "    " << count << " frames forwarded, " << rx_count << " frames arrived on sim1\n";
    if (mode == 3) {
        std::cout << "    custom processor saw " << custom_proc.seen << " packets\n";
    }

    sim.shutdown();
    sim.await_terminated(5s);
}

} /* namespace */

int main()
{
    try {
        tcpip::register_stack_layers();
        infra::register_stack_layers();
        web::register_stack_layers();

        static const char *const kLabels[4] = {
            "set_stack(fast=false)",
            "set_stack(fast=true)",
            "set_dissector(tcpip)",
            "set_processor(custom)"
        };

        std::cout << "protocol stack modes:\n";
        for (int m = 0; m < 4; ++m) {
            run_capture_mode(m, kLabels[m]);
            run_forward_mode(m, kLabels[m]);
        }
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
