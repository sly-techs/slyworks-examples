/*
 * Sly Technologies SDK - C++20 example ex822: NetScope dissector registry and ProtocolSelector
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
 * Shows how an application configures protocol dissection once, at the
 * NetScope level, and then uses selective dissection on live traffic:
 *
 * 1. NetScope owns a dissector registry that starts with every linked
 *    protocol pack. Packs and single protocols can be disabled before the
 *    registry is activated, and NetScope::to_string() prints which packs
 *    are available, loaded, or disabled.
 * 2. NetScope::create_selector() and PacketRuntime::create_selector() return
 *    selector builders whose selector identifiers are unique within the scope.
 * 3. Capture builder using_select() records only the selected headers. With
 *    TYPE3 descriptors the selected headers land in their selector slots,
 *    and the TYPE3 line carries the selector identifier.
 *
 * Backend use cases
 * -----------------
 * The example uses SimWorks in standalone simulation mode with synthetic
 * frames. The same NetScope registry and Capture pipeline run unchanged on
 * PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()  configure the scope registry, print its dump, build a selector,
 *         and capture DNS, HTTP, TLS, and VXLAN frames with using_select()
 *
 * See also
 * --------
 * <sly/networks.hpp>
 * <sly/protocol/core/stack/registry.hpp>
 * c/ex822_scope_registry_and_selector.c
 */

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/descriptor/descriptor.hpp>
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

/* Lists the protocol packs of the scope registry and turns VXLAN off and on. */
void configure_scope_registry(NetScope &scope)
{
    const DissectorRegistry &reg = scope.registry();
    std::cout << "packs registered in the scope registry: " << reg.pack_count() << '\n';
    for (std::size_t i = 0; i < reg.pack_count(); ++i) {
        const ProtocolPack pack = reg.pack_at(i);
        if (!pack) {
            continue;
        }
        std::cout << "  pack " << pack.pack_id() << ' ' << pack.name() << ": "
                  << (reg.is_pack_enabled(pack.pack_id()) ? "enabled" : "disabled") << '\n';
    }

    /* Selective configuration before activation: this application does not
       need VXLAN, so it turns that protocol off for the whole scope. */
    scope.enable_protocol(ProtocolId::Vxlan, false);
    std::cout << "VXLAN enabled in scope: " << (reg.protocol_enabled(ProtocolId::Vxlan) ? "yes" : "no") << '\n';

    std::cout << '\n' << scope.to_string() << '\n';

    scope.enable_protocol(ProtocolId::Vxlan, true);
}

} /* namespace */

int main()
{
    std::cout << "scope registry and selector:\n";
    try {
        /* 1. Create a NetScope and configure its dissector registry. */
        NetScope scope("scope-registry");
        configure_scope_registry(scope);

        SimWorks sim("scope-registry-sim", scope, SimSettings());
        std::cout << "SimWorks shares the scope registry: "
                  << (sim.dissector_registry() == scope.dissector_registry() ? "yes" : "no") << '\n';

        /* 2. Two selectors with scope-unique identifiers: one from the scope,
              one from the SimWorks session. */
        SelectorBuilder sb = scope.create_selector();
        sb.select(ProtocolId::Dns).select(ProtocolId::Http, 1u);
        ProtocolSelector sel = sb.apply();

        SelectorBuilder sb2 = sim.create_selector();
        sb2.select(ProtocolId::Tcp);
        ProtocolSelector sel2 = sb2.apply();
        std::cout << "selector ids: scope=" << sel.id() << " session=" << sel2.id() << '\n';

        /* 3. Capture with TYPE3 descriptors and dissect only the selected protocols (DNS and HTTP). */
        VirtualPort sim0 = sim.create_virtual_port("sim0");
        PacketChannel ch = sim.packet_channel("rx-0");
        Capture cap = sim.capture("cap", sim0)
                          .descriptor_type(DescriptorType::Type3)
                          .assign_to(ch)
                          .using_select(sel)
                          .apply();

        /* Frame 0: VLAN (VID 100) DNS query. Frame 1: HTTP GET. Frame 2: TLS over IPv6. Frame 3: VXLAN (VNI 42). */
        sim.send(sim0, SimFrames::dns());
        sim.send(sim0, SimFrames::http_get());
        sim.send(sim0, SimFrames::tls_handshake(nullptr, nullptr, 50176u, nullptr, true));
        sim.send(sim0, SimFrames::vxlan());

        static const char *const names[4] = {"dns", "http", "tls", "vxlan"};
        for (std::uint32_t i = 0; i < 4u; ++i) {
            Packet &p = ch.get();
            Dns dns;
            Http http;

            /* Selective dissection records only the selected headers. */
            std::cout << "  frame " << names[i] << " dns=" << (p.has_header(dns) ? 1 : 0)
                      << " http=" << (p.has_header(http) ? 1 : 0) << '\n';
            ch.release(p);
        }

        sim.shutdown();
        sim.await_terminated(5s);
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
