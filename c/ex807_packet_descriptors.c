/*
 * Sly Technologies SDK - example ex807: packet descriptors and payload views (C)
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
 * Demonstrates PacketDescriptor and Payload operations on a packet captured
 * from a VirtualPort: attaching a TYPE2 descriptor, setting length and
 * timestamp, recording headers with add_header(), binding header and Payload
 * views (has_header, sly_header_payload, sly_packet_payload), and
 * configuring TX routing fields (TX port, TX enabled, TX ignore).
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sly_sim_send() delivery. The same descriptor and payload
 * APIs work identically on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   captures one frame and exercises PacketDescriptor and Payload APIs
 *
 * See also
 * --------
 * <sly/protocol/core/descriptor/descriptor.h>
 * <sly/protocol/core/payload/payload.h>
 * cpp/ex807_packet_descriptors.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/time/timestamp.h>
#include <sly/common/version.h>
#include <sly/networks/iterator.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/address/ip4_address.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/descriptor/descriptor_type2.h>
#include <sly/protocol/core/payload/payload.h>
#include <sly/protocol/tcpip/tcpip.h>

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_packet_iterator_t *iter = NULL;
    uint8_t frame[128];

    sly_error_info_init(&err);
    sly_sim_settings_init(&settings);

    /* 1. Open SimWorks, create a VirtualPort, and send one UDP frame. */
    sly_networks_t *sim = sly_sim_open("packet-descriptors", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);

    sly_packet_iterator_builder_t *builder = sly_networks_packet_iterator_virtual_port(sim, sim0, &err);
    if (builder == NULL || sly_packet_iterator_builder_apply(builder, &iter, &err) != SLY_OK) {
        fprintf(stderr, "cannot open packet iterator: %s\n", err.message);
        sly_networks_close(sim);
        return 1;
    }
    size_t len = sly_sim_frame_udp(frame, sizeof frame, 6000u, 6001u, 18u, 30u, 64u, 7u);
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);

    sly_packet_t *p = sly_packet_iterator_next(iter, &err);
    if (p == NULL) {
        fprintf(stderr, "no packet captured: %s\n", err.message);
        sly_packet_iterator_close(iter);
        sly_networks_close(sim);
        return 1;
    }

    /* 2. Attach a TYPE2 descriptor and set its length and timestamp. */
    sly_descriptor_type2_wire_t d2;
    memset(&d2, 0, sizeof d2);
    sly_packet_set_descriptor(p, SLY_DESCRIPTOR_TYPE2, &d2, sizeof d2, &err);
    sly_packet_descriptor_t d = sly_packet_get_descriptor(p);
    sly_packet_descriptor_set_length(&d, sly_packet_length(p), &err);

    sly_timestamp_t ts = { 1700000000123456789LL, SLY_TS_EPOCH_NANO };
    sly_packet_descriptor_set_timestamp(&d, &ts, &err);
    sly_packet_descriptor_get_timestamp(&d, &ts, &err);
    printf("captured %u bytes, timestamp %lld ns\n", sly_packet_length(p), (long long)ts.value);

    /* 3. Record the Ethernet, IPv4, and UDP headers and bind header and payload views. */
    sly_eth_t eth;
    sly_ip4_t ip4;
    sly_udp_t udp;
    sly_payload_t trailing_payload;
    sly_payload_t udp_payload;
    sly_payload_t full_payload;
    sly_eth_init(&eth);
    sly_ip4_init(&ip4);
    sly_udp_init(&udp);
    sly_payload_init(&trailing_payload);
    sly_payload_init(&udp_payload);
    sly_payload_init(&full_payload);

    sly_packet_descriptor_clear_headers(&d);
    sly_packet_descriptor_add_header(&d, SLY_PROTO_ETHERNET, 0u, 14u, &err);
    sly_packet_descriptor_add_header(&d, SLY_PROTO_IPV4, 14u, 20u, &err);
    sly_packet_descriptor_add_header(&d, SLY_PROTO_UDP, 34u, 8u, &err);

    sly_packet_has_header(p, &eth.hdr);
    sly_packet_has_header(p, &trailing_payload.hdr);
    sly_packet_payload(p, &full_payload, &err);

    if (sly_packet_has_header(p, &ip4.hdr) && sly_packet_has_header(p, &udp.hdr)) {
        sly_header_payload(&udp.hdr, &udp_payload, &err);
        char src_ip[SLY_IP4_ADDR_STR_MAX];
        char dst_ip[SLY_IP4_ADDR_STR_MAX];
        sly_ip4_address_format_u32(sly_ip4_src(&ip4), src_ip, sizeof src_ip);
        sly_ip4_address_format_u32(sly_ip4_dst(&ip4), dst_ip, sizeof dst_ip);
        printf("IPv4 %s -> %s TTL %u, UDP %u -> %u, payload %u B (trailing %u B, full %u B)\n",
               src_ip, dst_ip, sly_ip4_ttl(&ip4),
               sly_udp_src_port(&udp), sly_udp_dst_port(&udp),
               sly_payload_length(&udp_payload), sly_payload_length(&trailing_payload),
               sly_payload_length(&full_payload));
    }

    /* 4. Rebuild the header list with only Ethernet and IPv4. */
    sly_packet_descriptor_clear_headers(&d);
    sly_packet_descriptor_add_header(&d, SLY_PROTO_ETHERNET, 0u, 14u, &err);
    sly_packet_descriptor_add_header(&d, SLY_PROTO_IPV4, 14u, 20u, &err);
    printf("after rebuild: IPv4 recorded %s, UDP recorded %s\n",
           sly_packet_has_header(p, &ip4.hdr) ? "yes" : "no",
           sly_packet_has_header(p, &udp.hdr) ? "yes" : "no");

    /* 5. Set and read the transmit routing fields of the descriptor. */
    sly_packet_descriptor_set_tx_port(&d, 1u, &err);
    sly_packet_descriptor_set_tx_enabled(&d, true, &err);
    printf("TX port %u, TX enabled %s, TX ignore %s\n", sly_packet_descriptor_get_tx_port(&d),
           sly_packet_descriptor_is_tx_enabled(&d) ? "yes" : "no",
           sly_packet_descriptor_is_tx_ignore(&d) ? "yes" : "no");
    sly_packet_descriptor_set_tx_ignore(&d, true, &err);
    printf("TX ignore set: %s\n", sly_packet_descriptor_is_tx_ignore(&d) ? "yes" : "no");

    sly_packet_iterator_close(iter);
    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);
    sly_networks_close(sim);
    return 0;
}
