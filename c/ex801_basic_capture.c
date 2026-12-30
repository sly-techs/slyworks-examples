/*
 * Sly Technologies SDK - example ex801: basic packet capture (C)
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
 * Opens SimWorks with the packet dissector enabled, creates a VirtualPort, sends
 * sample Ethernet/IPv4/TCP frames into it, and reads them on the calling
 * thread with a PacketIterator. Each frame is dissected and its Ethernet,
 * IPv4, TCP, and Payload fields are printed using built-in address formatters.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sly_sim_send() delivery. The same capture and dissection
 * code (minus simulation frame injection) runs unchanged on PcapWorks,
 * DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   opens SimWorks, captures frames on a VirtualPort, and prints fields
 *
 * See also
 * --------
 * <sly/networks/sim.h>
 * <sly/networks/iterator.h>
 * cpp/ex801_basic_capture.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include <sly/common/version.h>
#include <sly/networks/iterator.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/address/ip4_address.h>
#include <sly/protocol/core/address/mac_address.h>
#include <sly/protocol/core/payload/payload.h>
#include <sly/protocol/tcpip/tcpip.h>

#define FRAME_COUNT 4u

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_packet_iterator_t *iter = NULL;
    sly_packet_t *p;
    uint32_t count = 0u;
    uint64_t bytes = 0u;

    sly_error_info_init(&err);

    /*
     * Opening a session does not check versions. An application that wants
     * the check calls sly_require_compatible_version() itself, passing the
     * SLY_VERSION of the headers it was built with.
     */
    if (sly_require_compatible_version(SLY_VERSION, &err) != SLY_OK) {
        fprintf(stderr, "incompatible library version: %s\n", err.message);
        return 1;
    }

    /* 1. Open SimWorks with the packet dissector enabled and create a VirtualPort. */
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    sly_networks_t *sim = sly_sim_open("basic-capture", &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);

    /* 2. Open a PacketIterator directly on VirtualPort sim0 and send TCP frames. */
    sly_packet_iterator_builder_t *builder = sly_networks_packet_iterator_virtual_port(sim, sim0, &err);
    if (builder == NULL || sly_packet_iterator_builder_apply(builder, &iter, &err) != SLY_OK) {
        fprintf(stderr, "cannot open packet iterator: %s\n", err.message);
        sly_networks_close(sim);
        return 1;
    }
    sly_sim_send_tcp_frames(sim, sim0, FRAME_COUNT, 40000u, 443u, 16u, &err);

    /* 3. Iterate packets and print dissected headers with the built-in address formatters. */
    printf("basic capture on backend '%s'\n", sly_networks_backend_name(sim));
    sly_eth_t eth;
    sly_ip4_t ip4;
    sly_tcp_t tcp;
    sly_payload_t payload;
    sly_eth_init(&eth);
    sly_ip4_init(&ip4);
    sly_tcp_init(&tcp);
    sly_payload_init(&payload);

    while (count < FRAME_COUNT && (p = sly_packet_iterator_next(iter, &err)) != NULL) {
        count++;
        bytes += sly_packet_length(p);

        if (sly_packet_has_header(p, &eth.hdr) &&
            sly_packet_has_header(p, &ip4.hdr) &&
            sly_packet_has_header(p, &tcp.hdr)) {
            uint8_t src_mac[SLY_MAC_ADDR_LEN];
            uint8_t dst_mac[SLY_MAC_ADDR_LEN];
            char src_mac_str[SLY_MAC_ADDR_STR_MAX];
            char dst_mac_str[SLY_MAC_ADDR_STR_MAX];
            char src_ip_str[SLY_IP4_ADDR_STR_MAX];
            char dst_ip_str[SLY_IP4_ADDR_STR_MAX];

            sly_eth_src(&eth, src_mac);
            sly_eth_dst(&eth, dst_mac);
            sly_mac_address_format(src_mac, src_mac_str, sizeof src_mac_str);
            sly_mac_address_format(dst_mac, dst_mac_str, sizeof dst_mac_str);
            sly_ip4_address_format_u32(sly_ip4_src(&ip4), src_ip_str, sizeof src_ip_str);
            sly_ip4_address_format_u32(sly_ip4_dst(&ip4), dst_ip_str, sizeof dst_ip_str);
            sly_packet_has_header(p, &payload.hdr);

            printf("#%u %u bytes  %s -> %s  %s:%u -> %s:%u  ttl=%u payload=%u B\n",
                   count, sly_packet_length(p), src_mac_str, dst_mac_str,
                   src_ip_str, sly_tcp_src_port(&tcp),
                   dst_ip_str, sly_tcp_dst_port(&tcp),
                   sly_ip4_ttl(&ip4), sly_payload_length(&payload));
        }
    }

    /* 4. Close the iterator, shut SimWorks down, and report the port counters. */
    sly_packet_iterator_close(iter);
    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);

    sly_port_stats_t stats;
    sly_port_stats_init(&stats);
    sly_virtual_port_stats(sim0, &stats, &err);
    sly_networks_close(sim);

    printf("basic capture: %u packets, %llu bytes (rx=%llu)\n", count,
           (unsigned long long)bytes, (unsigned long long)stats.rx_packets);
    return 0;
}
