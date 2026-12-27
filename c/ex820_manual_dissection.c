/*
 * Sly Technologies SDK - C example ex820: manual on-demand packet dissection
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
 * Demonstrates hot-path capture with lightweight TYPE1 descriptors (packet
 * dissector disabled) followed by manual, on-demand dissection in user code.
 * Each captured packet arrives with a 16-byte TYPE1 descriptor and no header
 * table. When the application decides to inspect a packet, it attaches a
 * 32-byte TYPE2 descriptor, invokes the registered "tcpip" PacketDissector,
 * binds Ethernet/IPv4/UDP or TCP headers, and renders Detail::SUMMARY text.
 *
 * Backend use cases
 * -----------------
 * - High-rate capture / filtering pipelines that keep the RX hot path on
 *   lightweight TYPE1 descriptors and dissect only selected packets on demand
 *   (e.g., anomaly inspection, sampling, or control-plane punt).
 * - Identical C code runs against SimWorks, PcapWorks, DpdkWorks, or
 *   NapatechWorks by swapping the open call and port handle.
 *
 * Start here
 * ----------
 * main()  capture with TYPE1 -> attach TYPE2 -> dissect -> inspect + SUMMARY
 *
 * See also
 * --------
 * <sly/protocol/core/stack/packet_dissector.h>
 * cpp/ex820_manual_dissection.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/error.h>
#include <sly/common/text/text.h>
#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/networks/virtual_port.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/descriptor/descriptor_type2.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/core/stack/packet_dissector.h>
#include <sly/protocol/core/text.h>
#include <sly/protocol/tcpip/tcpip.h>

#define FRAME_COUNT 2u

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_capture_t *cap = NULL;
    uint8_t frame[128];
    size_t len;

    sly_error_info_init(&err);

    /* 1. Open SimWorks with the packet dissector disabled and configure TYPE1 capture. */
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, false);
    sly_networks_t *sim = sly_sim_open("manual-dissection", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }

    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_packet_channel_t *ch = sly_networks_packet_channel(sim, "rx-0", 0u, &err);
    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_builder_set_descriptor_type(cb, SLY_DESCRIPTOR_TYPE1, &err);
    if (sly_capture_builder_apply(cb, &cap, &err) != SLY_OK) {
        fprintf(stderr, "cannot start capture: %s\n", err.message);
        sly_networks_close(sim);
        return 1;
    }

    const sly_packet_dissector_t *dissector = sly_dissector_find_by_name("tcpip");
    if (dissector == NULL) {
        fprintf(stderr, "tcpip PacketDissector not found\n");
        sly_networks_close(sim);
        return 1;
    }

    /* 2. Send one UDP frame and one TCP frame into sim0. */
    len = sly_sim_frame_udp(frame, sizeof frame, 5000u, 53u, 1u, 64u, 60u, 18u);
    sly_virtual_port_send_bytes(sim0, frame, (uint32_t)len, &err);
    len = sly_sim_frame_tcp(frame, sizeof frame, 44000u, 443u, 16u, 2u, 64u, 2u);
    sly_virtual_port_send_bytes(sim0, frame, (uint32_t)len, &err);

    /* 3. Receive raw TYPE1 packets, attach a TYPE2 descriptor, and dissect on demand. */
    sly_eth_t eth;
    sly_udp_t udp;
    sly_tcp_t tcp;
    sly_eth_init(&eth);
    sly_udp_init(&udp);
    sly_tcp_init(&tcp);

    uint32_t count = 0u;
    while (count < FRAME_COUNT && sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        count++;

        /* Hot path: the packet arrives with a TYPE1 descriptor and no recorded headers. */
        printf("#%u: descriptor TYPE%d, Ethernet recorded before dissection: %s\n", count,
               sly_packet_descriptor_type(p) == SLY_DESCRIPTOR_TYPE1 ? 1 : 2,
               sly_packet_has_header(p, &eth.hdr) ? "yes" : "no");

        /* On-demand dissection: attach a TYPE2 descriptor and run the PacketDissector. */
        sly_descriptor_type2_wire_t d2;
        memset(&d2, 0, sizeof d2);
        sly_packet_set_descriptor(p, SLY_DESCRIPTOR_TYPE2, &d2, sizeof d2, &err);
        sly_packet_descriptor_t d_after = sly_packet_get_descriptor(p);
        sly_packet_descriptor_set_length(&d_after, sly_packet_length(p), &err);
        sly_packet_dissector_dissect(dissector, p);

        if (sly_packet_has_header(p, &udp.hdr)) {
            printf("    UDP destination port %u\n", sly_udp_dst_port(&udp));
        } else if (sly_packet_has_header(p, &tcp.hdr)) {
            printf("    TCP destination port %u\n", sly_tcp_dst_port(&tcp));
        }

        sly_text_t *summary = sly_packet_to_text(p, SLY_DETAIL_SUMMARY, &err);
        if (summary != NULL) {
            printf("    %s\n", sly_text_data(summary));
            sly_text_release(summary);
        }

        sly_packet_channel_release(ch, p, &err);
    }

    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);
    printf("manual dissection: %u frames\n", count);

    sly_capture_close(cap);
    sly_networks_close(sim);
    return 0;
}
