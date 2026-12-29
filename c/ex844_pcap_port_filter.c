/*
 * Sly Technologies SDK - example ex844: port selection with port filters (C)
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
 * Lists the ports of a PcapWorks session with their canonical L2 frame type
 * names from sly_l2_frame_name(), then selects ports with
 * sly_port_filter_t criteria: Ethernet link-up non-loopback ports,
 * loopback ports, a name prefix, and a link-layer type. The first and nth
 * selected ports are taken from the filtered list. The example only lists
 * ports, so it needs neither capture permission nor root.
 *
 * Start here
 * ----------
 * main()   lists ports and prints the ports selected by each port filter
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/networks/port_filter.h>
 * cpp/ex844_pcap_port_filter.cpp
 */


#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/networks/port_filter.h>
#include <sly/protocol/core/address/mac_address.h>
#include <sly/protocol/core/l2_frame_type.h>

static void print_filtered(sly_networks_t *pcap, const char *label, const sly_port_filter_t *f)
{
    sly_port_info_t out[64];
    uint32_t n = sly_networks_ports_filtered(pcap, f, out, 64u);
    printf("%-44s %u port(s)", label, n);
    for (uint32_t i = 0; i < n && i < 64u; i++) {
        printf(" %s", out[i].name);
    }
    printf("\n");
}

/* Prints the selected port at position index of the filtered list, if any. */
static void print_position(sly_networks_t *pcap, const char *label, const sly_port_filter_t *f,
                           uint32_t index)
{
    sly_port_info_t out[64];
    uint32_t n = sly_networks_ports_filtered(pcap, f, out, 64u);
    printf("%-44s %u port(s)", label, index < n ? 1u : 0u);
    if (index < n && index < 64u) {
        printf(" %s", out[index].name);
    }
    printf("\n");
}

int main(void)
{
    sly_error_info_t err;
    sly_error_info_init(&err);

    sly_networks_t *pcap = sly_pcap_open("pcap-port-filter", SLY_VERSION, NULL, &err);
    if (pcap == NULL) {
        fprintf(stderr, "sly_pcap_open failed: %s\n", err.message);
        return 1;
    }

    uint32_t count = sly_networks_port_count(pcap);
    printf("pcap ports: %u\n", count);
    for (uint32_t i = 0; i < count; i++) {
        sly_port_info_t pi;
        pi.struct_size = sizeof pi;
        if (sly_networks_port_info(pcap, i, &pi, &err) != SLY_OK) {
            continue;
        }
        char mac[SLY_MAC_ADDR_STR_MAX];
        sly_mac_address_format(pi.mac_address, mac, sizeof mac);
        printf("  port %u %-16s l2=%-12s %s%s%s mac=%s\n", pi.port_id, pi.name,
               sly_l2_frame_name((uint8_t)pi.l2_type),
               pi.link_up ? "up" : "down",
               (pi.flags & SLY_PORT_F_LOOPBACK) != 0u ? " loopback" : "",
               (pi.flags & SLY_PCAP_PORT_F_OFFLINE) != 0u ? " offline" : "",
               pi.mac_address_present ? mac : "-");
    }

    sly_port_filter_t f;
    sly_port_filter_init(&f);
    print_filtered(pcap, "all ports", &f);

    sly_port_filter_init(&f);
    sly_port_filter_set_l2_type(&f, SLY_L2_FRAME_ETHERNET);
    sly_port_filter_set_link_state(&f, SLY_PORT_LINK_UP);
    sly_port_filter_set_flags(&f, SLY_PORT_F_LOOPBACK, 0u);
    print_filtered(pcap, "ethernet, link up, not loopback", &f);
    print_position(pcap, "ethernet, link up, not loopback: first()", &f, 0u);

    sly_port_filter_init(&f);
    sly_port_filter_set_flags(&f, SLY_PORT_F_LOOPBACK, SLY_PORT_F_LOOPBACK);
    print_filtered(pcap, "loopback", &f);

    sly_port_filter_init(&f);
    sly_port_filter_set_name_prefix(&f, "lo");
    print_filtered(pcap, "name prefix \"lo\"", &f);

    sly_port_filter_init(&f);
    sly_port_filter_set_l2_type(&f, SLY_L2_FRAME_ETHERNET);
    print_filtered(pcap, "l2_type ethernet", &f);

    sly_port_filter_init(&f);
    print_position(pcap, "nth(1)", &f, 1u);

    sly_networks_close(pcap);
    return 0;
}
