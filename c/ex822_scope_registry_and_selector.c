/*
 * Sly Technologies SDK - C example ex822: NetScope dissector registry and ProtocolSelector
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
 *    registry is activated, and sly_net_scope_to_text() prints which
 *    packs are available, loaded, or disabled.
 * 2. sly_net_scope_create_selector() and
 *    sly_networks_create_selector() create selector builders whose
 *    selector identifiers are unique within the scope.
 * 3. * The Capture builder method using_select(), configured with
 *    sly_capture_builder_using_select() records only the selected
 *    headers. With TYPE3 descriptors the selected headers land in their
 *    selector slots, and the TYPE3 line carries the selector identifier.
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
 * <sly/networks/net_scope.h>
 * <sly/protocol/core/stack/registry.h>
 * cpp/ex822_scope_registry_and_selector.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/net_scope.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/core/stack/registry.h>
#include <sly/protocol/infra/dns/dns.h>
#include <sly/protocol/tcpip/ethernet/ethernet.h>
#include <sly/protocol/web/http/http.h>

#define FRAME_COUNT 4u

/* Lists the protocol packs of the scope registry and turns VXLAN off and on. */
static void configure_scope_registry(sly_net_scope_t *scope)
{
    sly_error_info_t err;
    sly_error_info_init(&err);
    sly_dissector_registry_t *reg = sly_net_scope_dissector_registry(scope);
    char text[4096];

    printf("linked packs in catalog: %zu\n", sly_protocol_pack_catalog_count());
    for (size_t i = 0; i < sly_protocol_pack_catalog_count(); i++) {
        const sly_protocol_pack_t *pack = sly_protocol_pack_catalog_at(i);
        printf("  pack %u %s: %s\n", pack->pack_id, pack->name,
               sly_dissector_registry_has_pack(reg, pack->pack_id) ? "loaded" : "not loaded");
    }

    /* Selective configuration before activation: this application does not
       need VXLAN, so it turns that protocol off for the whole scope. */
    sly_net_scope_enable_protocol(scope, SLY_PROTO_VXLAN, false, &err);
    printf("VXLAN enabled in scope: %s\n",
           sly_dissector_registry_protocol_enabled(reg, SLY_PROTO_VXLAN) ? "yes" : "no");

    sly_net_scope_to_text(scope, SLY_DETAIL_HIGH, text, sizeof text);
    printf("\n%s\n", text);

    sly_net_scope_enable_protocol(scope, SLY_PROTO_VXLAN, true, &err);
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_capture_t *cap = NULL;

    /* Frame 0: VLAN (VID 100) DNS query. Frame 1: HTTP GET. Frame 2: TLS over IPv6. Frame 3: VXLAN (VNI 42). */
    uint8_t frame_dns[128];
    uint8_t frame_http[128];
    uint8_t frame_tls[128];
    uint8_t frame_vxlan[128];
    const uint8_t *frames[FRAME_COUNT] = { frame_dns, frame_http, frame_tls, frame_vxlan };
    const uint32_t lengths[FRAME_COUNT] = {
        (uint32_t)sly_sim_frame_dns(frame_dns, sizeof frame_dns, NULL, NULL, 49153u, 53u, NULL, 100u),
        (uint32_t)sly_sim_frame_http_get(frame_http, sizeof frame_http, NULL, NULL, 50000u, NULL, NULL),
        (uint32_t)sly_sim_frame_tls_handshake(frame_tls, sizeof frame_tls, NULL, NULL, 50176u, NULL, 1),
        (uint32_t)sly_sim_frame_vxlan(frame_vxlan, sizeof frame_vxlan, NULL, NULL, 42u, NULL, NULL, 1000u,
                                          2000u, 0, NULL, 4u)
    };
    static const char *const names[FRAME_COUNT] = { "dns", "http", "tls", "vxlan" };

    sly_error_info_init(&err);
    printf("scope registry and selector:\n");

    /* 1. Create a NetScope and configure its dissector registry. */
    sly_net_scope_t *scope = sly_net_scope_create("scope-registry", &err);
    if (scope == NULL) {
        fprintf(stderr, "cannot create NetScope: %s\n", err.message);
        return 1;
    }
    configure_scope_registry(scope);

    sly_sim_settings_init(&settings);
    sly_networks_t *sim = sly_sim_open_in_scope("scope-registry-sim", SLY_VERSION, scope, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        sly_net_scope_destroy(scope);
        return 1;
    }
    printf("SimWorks shares the scope registry: %s\n",
           sly_networks_dissector_registry(sim) == sly_net_scope_dissector_registry(scope) ? "yes" : "no");

    /* 2. Two selectors with scope-unique identifiers: one from the scope, one
          from the SimWorks session. */
    sly_protocol_selector_builder_t *sb = sly_net_scope_create_selector(scope, 1u, &err);
    sly_protocol_selector_builder_select(sb, SLY_PROTO_DNS, 0u, 1u);
    sly_protocol_selector_builder_select(sb, SLY_PROTO_HTTP, 1u, 1u);
    sly_protocol_selector_t *sel = sly_protocol_selector_builder_apply(sb, &err);

    sly_protocol_selector_builder_t *sb2 = sly_networks_create_selector(sim, 1u, &err);
    sly_protocol_selector_builder_select(sb2, SLY_PROTO_TCP, 0u, 1u);
    sly_protocol_selector_t *sel2 = sly_protocol_selector_builder_apply(sb2, &err);
    if (sel != NULL && sel2 != NULL) {
        printf("selector ids: scope=%u session=%u\n", (unsigned)sly_protocol_selector_id(sel),
               (unsigned)sly_protocol_selector_id(sel2));
    }

    /* 3. Capture with TYPE3 descriptors and dissect only the selected protocols (DNS and HTTP). */
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_packet_channel_t *ch = sly_networks_packet_channel(sim, "rx-0", NULL, &err);
    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_set_descriptor_type(cb, SLY_DESCRIPTOR_TYPE3, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_builder_using_select(cb, sel, &err);
    sly_capture_builder_apply(cb, &cap, &err);

    for (uint32_t i = 0; i < FRAME_COUNT; i++) {
        sly_sim_send(sim, sim0, frames[i], lengths[i], &err);
    }

    for (uint32_t i = 0; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        sly_dns_t dns;
        sly_http_t http;
        sly_eth_t eth;
        sly_dns_init(&dns);
        sly_http_init(&http);
        sly_eth_init(&eth);

        /* Selective dissection records only the selected headers, so the
           unselected Ethernet header is not recorded. */
        printf("  frame %-5s dns=%d http=%d ethernet=%d\n", names[i],
               sly_packet_has_header(p, &dns.hdr) ? 1 : 0,
               sly_packet_has_header(p, &http.hdr) ? 1 : 0,
               sly_packet_has_header(p, &eth.hdr) ? 1 : 0);
        sly_packet_channel_release(ch, p, &err);
    }

    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_networks_close(sim);
    sly_protocol_selector_destroy(sel);
    sly_protocol_selector_destroy(sel2);
    sly_protocol_selector_builder_destroy(sb);
    sly_protocol_selector_builder_destroy(sb2);
    sly_net_scope_destroy(scope);
    return 0;
}
