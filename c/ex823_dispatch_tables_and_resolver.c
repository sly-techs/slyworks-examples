/*
 * Sly Technologies SDK - C example ex823: swappable dispatch tables and dispatch resolver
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
 * sly_protocol_stack_builder_* and used by Capture through
 * sly_capture_builder_using_stack():
 *
 * 1. PortTable: clone the port table of the scope registry, map a custom
 *    UDP port (5353 is not used; 5300 is mapped here) to the DNS handler
 *    that port 53 uses, and give the table to the stack blueprint.
 * 2. DispatchResolver: install a resolver that is called before payload
 *    dispatch. For traffic from one IPv4 subnet it returns
 *    SLY_DISPATCH_OVERRIDE with SLY_PROTO_PAYLOAD, so payloads
 *    that look like HTTP are kept as raw payload. For traffic from another
 *    subnet it returns SLY_DISPATCH_PROFILE with its own port table,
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
 * <sly/protocol/core/stack/registry.h>
 * <sly/protocol/core/stack/protocol_stack.h>
 * cpp/ex823_dispatch_tables_and_resolver.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/net_scope.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/core/stack/registry.h>
#include <sly/protocol/core/table/tables.h>
#include <sly/protocol/infra/dissector.h>
#include <sly/protocol/infra/dns/dns.h>
#include <sly/protocol/tcpip/dissector.h>
#include <sly/protocol/web/dissector.h>
#include <sly/protocol/web/http/http.h>

#define CUSTOM_DNS_PORT 5300u

typedef struct resolver_config {
    const sly_port_table_t *subnet_ports; /* profile for 10.0.0.0/8 */
} resolver_config_t;

/*
 * Called before TCP/UDP payload dispatch. ctx gives the L3 header, so the
 * resolver can decide per source address.
 */
static void dispatch_resolver(const sly_layer_ctx_t *ctx, void *user,
                              sly_dispatch_decision_t *out)
{
    const resolver_config_t *cfg = (const resolver_config_t *)user;
    if (ctx->ip_version != 4u || ctx->l3_offset + 20u > ctx->length) {
        return;
    }
    const uint8_t *src = ctx->data + ctx->l3_offset + 12;
    if (src[0] == 192u && src[1] == 168u && src[2] == 1u) {
        /* 192.168.1.0/24: keep the payload raw, even if it looks like HTTP. */
        out->action = SLY_DISPATCH_OVERRIDE;
        out->protocol_id = SLY_PROTO_PAYLOAD;
    } else if (src[0] == 10u && cfg->subnet_ports != NULL) {
        /* 10.0.0.0/8: use the subnet-specific port table. */
        out->action = SLY_DISPATCH_PROFILE;
        out->port_table = cfg->subnet_ports;
    }
}

/* Captures frames with the given stack blueprint (NULL = default stack). */
static void run_capture(const char *label, sly_protocol_stack_t *stack,
                        const uint8_t *const frames[], const uint32_t lengths[], uint32_t count)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_error_info_init(&err);
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);

    sly_networks_t *sim = sly_sim_open(label, SLY_VERSION, &settings, &err);
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_packet_channel_t *ch = sly_networks_packet_channel(sim, "rx-0", NULL, &err);

    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    if (stack != NULL) {
        sly_capture_builder_using_stack(cb, stack, &err);
    }
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    for (uint32_t i = 0; i < count; i++) {
        sly_sim_send(sim, sim0, frames[i], lengths[i], &err);
    }

    printf("%s:\n", label);
    for (uint32_t i = 0; i < count; i++) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        sly_dns_t dns;
        sly_http_t http;
        sly_dns_init(&dns);
        sly_http_init(&http);
        printf("  frame %u: dns=%d http=%d\n", i,
               sly_packet_has_header(p, &dns.hdr) ? 1 : 0,
               sly_packet_has_header(p, &http.hdr) ? 1 : 0);
        sly_packet_channel_release(ch, p, &err);
    }

    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_networks_close(sim);
}

int main(void)
{
    sly_error_info_t err;
    sly_error_info_init(&err);
    sly_protocol_tcpip_register_stack_layers();
    sly_protocol_infra_register_stack_layers();
    sly_protocol_web_register_stack_layers();
    printf("dispatch tables and resolver:\n");

    uint8_t frame_dns[128];
    uint8_t frame_http[128];
    uint8_t dns_custom[128];
    const uint32_t dns_len =
        (uint32_t)sly_sim_frame_dns(frame_dns, sizeof frame_dns, NULL, NULL, 49153u, 53u, NULL, 100u);
    const uint32_t http_len =
        (uint32_t)sly_sim_frame_http_get(frame_http, sizeof frame_http, NULL, NULL, 50000u, NULL, NULL);
    const uint32_t dns_custom_len = (uint32_t)sly_sim_frame_dns(dns_custom, sizeof dns_custom, NULL, NULL,
                                                                    49153u, CUSTOM_DNS_PORT, NULL, 100u);
    /* Clear the DNS payload of the custom-port frame so only the port decides. */
    memset(dns_custom + 46, 0, dns_custom_len - 46u);

    /* Frame 0: DNS query from 10.0.0.1 to UDP port 5300 (custom DNS port).
       Frame 1: HTTP GET from 192.168.1.10 to TCP port 80.
       Frame 2: DNS query from 10.0.0.1 to UDP port 53. */
    const uint8_t *frames[3] = { dns_custom, frame_http, frame_dns };
    const uint32_t lengths[3] = { dns_custom_len, http_len, dns_len };

    /* 1. Default stack: UDP port 5300 is not recognized as DNS. */
    run_capture("default-stack", NULL, frames, lengths, 3u);

    /* 2. Build a subnet port table from the defaults of a scope registry and
          map the custom UDP port 5300 to DNS. */
    sly_net_scope_t *scope = sly_net_scope_create("dispatch-scope", &err);
    const sly_dissector_registry_t *reg = sly_net_scope_dissector_registry(scope);
    sly_port_table_t *ports = sly_port_table_clone(sly_dissector_registry_port_table(reg));
    sly_heuristic_table_t *heur = sly_heuristic_table_clone(sly_dissector_registry_heuristic_table(reg));

    sly_protocol_dissect_fn dns_handler = sly_port_table_find(ports, SLY_PORT_UDP, 53u);
    sly_port_table_register(ports, SLY_PORT_UDP, CUSTOM_DNS_PORT, dns_handler, SLY_PROTO_DNS);
    printf("port table entries: %zu\n", sly_port_table_count(ports));

    /* 3. Build a stack blueprint that consults the dispatch tables and the resolver. */
    resolver_config_t cfg = { ports };
    sly_protocol_stack_builder_t *sb = sly_protocol_stack_builder_create();
    sly_protocol_stack_builder_enable_packet_dissector(sb, false);
    sly_protocol_stack_builder_heuristic_table(sb, heur);
    sly_protocol_stack_builder_dispatch_resolver(sb, dispatch_resolver, &cfg);
    sly_protocol_stack_t stack;
    memset(&stack, 0, sizeof stack);
    sly_protocol_stack_builder_build(sb, &stack);
    sly_protocol_stack_builder_destroy(sb);

    run_capture("custom-dispatch", &stack, frames, lengths, 3u);

    sly_protocol_stack_release(&stack);
    sly_port_table_destroy(ports);
    sly_heuristic_table_destroy(heur);
    sly_net_scope_destroy(scope);
    return 0;
}
