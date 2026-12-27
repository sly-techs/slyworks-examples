#include <algorithm>
/*
 * Sly Technologies SDK - C++20 example ex823: swappable dispatch tables and dispatch resolver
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
 * Shows how an application changes how TCP and UDP payloads are dispatched
 * to application protocols, using a ProtocolStack blueprint built with
 * ProtocolStack::Builder and used by Capture through using_stack():
 *
 * 1. PortTable: clone the port table of the scope registry, map a custom
 *    UDP port (5300) to the DNS handler that port 53 uses, and give the
 *    table to the stack blueprint.
 * 2. DispatchResolver: install a resolver that is called before payload
 *    dispatch. For traffic from one IPv4 subnet it returns
 *    an override decision with ProtocolId::Payload, so payloads
 *    that look like HTTP are kept as raw payload. For traffic from another
 *    subnet it returns a profile decision with its own port table,
 *    which maps UDP port 5300 to DNS only for that subnet.
 *
 * Backend use cases
 * -----------------
 * The example uses SimWorks in standalone simulation mode with synthetic
 * frames. The same ProtocolStack blueprint runs unchanged on PcapWorks,
 * DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()  build the tables and resolver, capture frames with default and
 *         customized stacks, and print which application headers appear
 *
 * See also
 * --------
 * <sly/protocol/core/stack/registry.hpp>
 * <sly/protocol/core/stack/protocol_stack.hpp>
 * c/ex823_dispatch_tables_and_resolver.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <algorithm>
#include <span>
#include <vector>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/stack/protocol_stack.hpp>
#include <sly/protocol/core/stack/registry.hpp>
#include <sly/protocol/infra/dns/dns.hpp>
#include <sly/protocol/web/http/http.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::infra;
using namespace sly::protocol::web;
using namespace std::chrono_literals;

namespace {

constexpr std::uint16_t kCustomDnsPort = 5300u;

/*
 * Called before TCP/UDP payload dispatch. ctx gives the L3 header, so the
 * resolver can decide per source address.
 */
DispatchDecision dispatch_resolver(LayerContextView ctx, const PortTable &subnet_ports)
{
    if (!ctx || ctx.ip_version() != 4u || ctx.l3_offset() + 20u > ctx.packet_length()) {
        return DispatchDecision::use_default();
    }
    const std::uint8_t *src = ctx.data() + ctx.l3_offset() + 12;
    if (src[0] == 192u && src[1] == 168u && src[2] == 1u) {
        /* 192.168.1.0/24: keep the payload raw, even if it looks like HTTP. */
        return DispatchDecision::override_with(ProtocolId::Payload);
    }
    if (src[0] == 10u) {
        /* 10.0.0.0/8: use the subnet-specific port table. */
        return DispatchDecision::use_profile(subnet_ports);
    }
    return DispatchDecision::use_default();
}

/* Resolver object stored by the stack blueprint. */
struct SubnetResolver {
    const PortTable *subnet_ports;

    DispatchDecision operator()(LayerContextView ctx) const { return dispatch_resolver(ctx, *subnet_ports); }
};

/* Captures frames with the given stack blueprint (nullptr = default stack). */
void run_capture(const char *label, ProtocolStack *stack,
                 const std::vector<std::vector<std::uint8_t>> &frames)
{
    SimWorks sim(label, SimSettings().enable_packet_dissector(true));
    VirtualPort sim0 = sim.create_virtual_port("sim0");
    PacketChannel ch = sim.packet_channel("rx-0");

    auto builder = sim.capture("cap", sim0);
    builder.assign_to(ch);
    if (stack != nullptr) {
        builder.using_stack(*stack);
    }
    Capture cap = builder.apply();

    for (const auto &f : frames) {
        sim.send(sim0, std::span<const std::uint8_t>(f));
    }

    std::cout << label << ":\n";
    for (std::size_t i = 0; i < frames.size(); ++i) {
        Packet &p = ch.get();
        Dns dns;
        Http http;
        std::cout << "  frame " << i << ": dns=" << (p.has_header(dns) ? 1 : 0)
                  << " http=" << (p.has_header(http) ? 1 : 0) << '\n';
        ch.release(p);
    }

    sim.shutdown();
    sim.await_terminated(5s);
}

} /* namespace */

int main()
{
    std::cout << "dispatch tables and resolver:\n";
    try {
        /* DNS query on the custom UDP port 5300, with the DNS payload cleared so only the port decides. */
        std::vector<std::uint8_t> dns_custom = SimFrames::dns(nullptr, nullptr, 49153u, kCustomDnsPort);
        std::fill(dns_custom.begin() + 46, dns_custom.end(), std::uint8_t{0});

        /* Frame 0: DNS query from 10.0.0.1 to UDP port 5300 (custom DNS port).
           Frame 1: HTTP GET from 192.168.1.10 to TCP port 80.
           Frame 2: DNS query from 10.0.0.1 to UDP port 53. */
        const std::vector<std::vector<std::uint8_t>> frames = {
            dns_custom,
            SimFrames::http_get(),
            SimFrames::dns()
        };

        /* 1. Default stack: UDP port 5300 is not recognized as DNS. */
        run_capture("default-stack", nullptr, frames);

        /* 2. Build a subnet port table from the defaults of a scope registry and
              map the custom UDP port 5300 to DNS. */
        NetScope scope("dispatch-scope");
        PortTable subnet_ports = scope.registry().port_table();
        const auto dns_handler = subnet_ports.find(PortTransport::Udp, 53u);
        subnet_ports.register_port(PortTransport::Udp, kCustomDnsPort, dns_handler, ProtocolId::Dns);
        std::cout << "port table entries: " << subnet_ports.count() << '\n';

        /* 3. Build a stack blueprint that consults the resolver. */
        /* The stack blueprint stores a pointer to the resolver, so it must outlive the stack. */
        SubnetResolver resolver{&subnet_ports};
        ProtocolStack stack = ProtocolStack::Builder()
                                  .enable_packet_dissector(false)
                                  .dispatch_resolver(resolver)
                                  .build();

        run_capture("custom-dispatch", &stack, frames);
        stack.release();
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
