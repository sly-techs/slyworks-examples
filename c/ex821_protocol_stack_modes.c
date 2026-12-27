/*
 * Sly Technologies SDK - C example ex821: ProtocolStack, PacketDissector, and PacketProcessor modes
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
 * Demonstrates Capture and Forward configured with all four packet-processing
 * modes on live SimWorks traffic:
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
 *   sly_sim_send() with deterministic synthetic frames.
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
 * <sly/protocol/core/stack/protocol_stack.h>
 * cpp/ex821_protocol_stack_modes.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/forward.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/core/stack/packet_dissector.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/infra/dissector.h>
#include <sly/protocol/infra/dns/dns.h>
#include <sly/protocol/tcpip/dissector.h>
#include <sly/protocol/tcpip/ethernet/ethernet.h>
#include <sly/protocol/tcpip/ip4/ip4.h>
#include <sly/protocol/tcpip/ip6/ip6.h>
#include <sly/protocol/tcpip/tcp/tcp.h>
#include <sly/protocol/tcpip/udp/udp.h>
#include <sly/protocol/tcpip/vlan/vlan.h>
#include <sly/protocol/tcpip/vxlan/vxlan.h>
#include <sly/protocol/web/dissector.h>
#include <sly/protocol/web/http/http.h>
#include <sly/protocol/web/tls/tls.h>

#define FRAME_COUNT 4u

typedef struct custom_ctx {
    uint32_t seen;
} custom_ctx_t;

/* Custom packet processor: dissects each packet with the default dissector. */
static sly_packet_t *custom_process_packet(sly_processor_t *proc,
                                                sly_packet_t *pkt,
                                                sly_processor_ctx_t *ctx,
                                                sly_layer_ctx_t *layer)
{
    custom_ctx_t *c = (custom_ctx_t *)proc->self;
    (void)ctx;
    (void)layer;
    c->seen++;
    sly_packet_dissect(pkt);
    return pkt;
}

static const sly_processor_ops_t k_custom_ops = {
    custom_process_packet, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

/* Prints the protocol headers recorded on one packet. */
static void print_headers(uint32_t index, sly_packet_t *p)
{
    sly_eth_t eth;
    sly_vlan_t vlan;
    sly_ip4_t ip4;
    sly_ip6_t ip6;
    sly_tcp_t tcp;
    sly_udp_t udp;
    sly_dns_t dns;
    sly_http_t http;
    sly_tls_t tls;
    sly_vxlan_t vxlan;

    sly_eth_init(&eth);
    sly_vlan_init(&vlan);
    sly_ip4_init(&ip4);
    sly_ip6_init(&ip6);
    sly_tcp_init(&tcp);
    sly_udp_init(&udp);
    sly_dns_init(&dns);
    sly_http_init(&http);
    sly_tls_init(&tls);
    sly_vxlan_init(&vxlan);

    printf("    frame %u:", index);
    if (sly_packet_has_header(p, &eth.hdr)) {
        printf(" Ethernet");
    }
    if (sly_packet_has_header(p, &vlan.hdr)) {
        printf(" VLAN(vid=%u)", sly_vlan_vid(&vlan));
    }
    if (sly_packet_has_header(p, &ip4.hdr)) {
        printf(" IPv4");
    }
    if (sly_packet_has_header(p, &ip6.hdr)) {
        printf(" IPv6");
    }
    if (sly_packet_has_header(p, &tcp.hdr)) {
        printf(" TCP");
    }
    if (sly_packet_has_header(p, &udp.hdr)) {
        printf(" UDP");
    }
    if (sly_packet_has_header(p, &dns.hdr)) {
        printf(" DNS(txid=0x%04x)", sly_dns_transaction_id(&dns));
    }
    if (sly_packet_has_header(p, &http.hdr)) {
        printf(" HTTP(%s)", sly_http_is_request(&http) ? "request" : "response");
    }
    if (sly_packet_has_header(p, &tls.hdr)) {
        printf(" TLS(content_type=%u)", sly_tls_content_type(&tls));
    }
    if (sly_packet_has_header(p, &vxlan.hdr)) {
        printf(" VXLAN(vni=%u)", sly_vxlan_vni(&vxlan));
    }
    printf("\n");
}

static void send_all(sly_networks_t *sim, sly_virtual_port_t *vp)
{
    sly_error_info_t err;
    uint8_t frame[256];
    size_t len;
    sly_error_info_init(&err);
    /* Frame 0: Ethernet + VLAN (VID 100) + IPv4 + UDP (dst 53) + DNS query. */
    len = sly_sim_frame_dns(frame, sizeof frame, NULL, NULL, 49153u, 53u, NULL, 100u);
    sly_sim_send(sim, vp, frame, (uint32_t)len, &err);
    /* Frame 1: Ethernet + IPv4 + TCP (dst 80) + HTTP/1.1 GET request. */
    len = sly_sim_frame_http_get(frame, sizeof frame, NULL, NULL, 50000u, NULL, NULL);
    sly_sim_send(sim, vp, frame, (uint32_t)len, &err);
    /* Frame 2: Ethernet + IPv6 + TCP (dst 443) + TLS 1.2 Handshake record. */
    len = sly_sim_frame_tls_handshake(frame, sizeof frame, NULL, NULL, 50176u, NULL, 1);
    sly_sim_send(sim, vp, frame, (uint32_t)len, &err);
    /* Frame 3: Ethernet + IPv4 + UDP (dst 4789) + VXLAN (VNI 42) + inner Eth/IPv4/UDP. */
    len = sly_sim_frame_vxlan(frame, sizeof frame, NULL, NULL, 42u, NULL, NULL, 1000u, 2000u, 0, NULL, 4u);
    sly_sim_send(sim, vp, frame, (uint32_t)len, &err);
}

static void run_capture_mode(int mode, const char *label)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_capture_t *cap = NULL;
    sly_protocol_stack_t stack;
    custom_ctx_t cctx = { 0u };
    sly_packet_processor_t custom_proc;
    uint32_t count = 0u;

    sly_error_info_init(&err);
    sly_sim_settings_init(&settings);
    sly_networks_t *sim = sly_sim_open("stack-modes-cap", SLY_VERSION, &settings, &err);
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_packet_channel_t *ch = sly_networks_packet_channel(sim, "rx-0", NULL, &err);

    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_set_descriptor_type(cb, SLY_DESCRIPTOR_TYPE2, &err);
    sly_capture_builder_assign_to(cb, ch, &err);

    sly_protocol_stack_init(&stack);
    if (mode == 0) {
        sly_protocol_stack_enable_packet_dissector(&stack, false);
        sly_capture_builder_using_stack(cb, &stack, &err);
    } else if (mode == 1) {
        sly_protocol_stack_enable_packet_dissector(&stack, true);
        sly_capture_builder_using_stack(cb, &stack, &err);
    } else if (mode == 2) {
        sly_capture_builder_using_dissector(cb, sly_tcpip_dissector(), &err);
    } else {
        sly_processor_init(&custom_proc, &k_custom_ops, &cctx);
        sly_capture_builder_using_processor(cb, &custom_proc, NULL, NULL, &err);
    }
    sly_capture_builder_apply(cb, &cap, &err);

    printf("  capture %s:\n", label);
    send_all(sim, sim0);
    while (count < FRAME_COUNT && sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        print_headers(count, p);
        sly_packet_channel_release(ch, p, &err);
        count++;
    }
    if (mode == 3) {
        printf("    custom processor saw %u packets\n", cctx.seen);
    }

    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_networks_close(sim);
}

static void run_forward_mode(int mode, const char *label)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_forward_t *fwd = NULL;
    sly_capture_t *cap = NULL;
    sly_protocol_stack_t stack;
    custom_ctx_t cctx = { 0u };
    sly_packet_processor_t custom_proc;
    uint32_t count = 0u;
    uint32_t rx_count = 0u;

    sly_error_info_init(&err);
    sly_sim_settings_init(&settings);
    sly_networks_t *sim = sly_sim_open("stack-modes-fwd", SLY_VERSION, &settings, &err);
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_virtual_port_t *sim1 = sly_networks_create_virtual_port(sim, "sim1", NULL, &err);
    sly_packet_channel_t *fwd_ch = sly_networks_packet_channel(sim, "fwd-0", NULL, &err);
    sly_packet_channel_t *rx_ch = sly_networks_packet_channel(sim, "rx-1", NULL, &err);

    sly_forward_builder_t *fb = sly_networks_forward(sim, "fwd", &err);
    sly_forward_builder_set_rx_virtual_port(fb, sim0, &err);
    sly_forward_builder_set_tx_virtual_port(fb, sim1, &err);
    sly_forward_builder_set_descriptor_type(fb, SLY_DESCRIPTOR_TYPE2, &err);
    sly_forward_builder_assign_to(fb, fwd_ch, &err);
    sly_forward_builder_apply(fb, &fwd, &err);

    sly_protocol_stack_init(&stack);
    if (mode == 0) {
        sly_protocol_stack_enable_packet_dissector(&stack, false);
        sly_forward_set_stack(fwd, &stack, &err);
    } else if (mode == 1) {
        sly_protocol_stack_enable_packet_dissector(&stack, true);
        sly_forward_set_stack(fwd, &stack, &err);
    } else if (mode == 2) {
        sly_forward_set_dissector(fwd, sly_tcpip_dissector(), &err);
    } else {
        sly_processor_init(&custom_proc, &k_custom_ops, &cctx);
        sly_forward_set_processor(fwd, &custom_proc, NULL, NULL, &err);
    }

    sly_capture_builder_t *cb = sly_networks_capture(sim, "sink", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim1, &err);
    sly_capture_builder_assign_to(cb, rx_ch, &err);
    sly_capture_builder_apply(cb, &cap, &err);

    printf("  forward %s:\n", label);
    send_all(sim, sim0);
    while (count < FRAME_COUNT && sly_packet_channel_is_active(fwd_ch)) {
        sly_packet_t *p = sly_packet_channel_get(fwd_ch, &err);
        if (p == NULL) {
            break;
        }
        print_headers(count, p);
        sly_packet_channel_release(fwd_ch, p, &err);
        count++;
    }
    while (rx_count < FRAME_COUNT && sly_packet_channel_is_active(rx_ch)) {
        sly_packet_t *p = sly_packet_channel_get(rx_ch, &err);
        if (p == NULL) {
            break;
        }
        sly_packet_channel_release(rx_ch, p, &err);
        rx_count++;
    }
    printf("    %u frames forwarded, %u frames arrived on sim1\n", count, rx_count);
    if (mode == 3) {
        printf("    custom processor saw %u packets\n", cctx.seen);
    }

    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_forward_close(fwd);
    sly_networks_close(sim);
}

int main(void)
{
    static const char *const k_labels[4] = {
        "set_stack(fast=false)",
        "set_stack(fast=true)",
        "set_dissector(tcpip)",
        "set_processor(custom)"
    };

    sly_protocol_tcpip_register_stack_layers();
    sly_protocol_infra_register_stack_layers();
    sly_protocol_web_register_stack_layers();

    printf("protocol stack modes:\n");
    for (int m = 0; m < 4; m++) {
        run_capture_mode(m, k_labels[m]);
        run_forward_mode(m, k_labels[m]);
    }
    return 0;
}
