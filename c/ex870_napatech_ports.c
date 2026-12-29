/*
 * Sly Technologies SDK - example ex870: Napatech port listing and information (C)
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
 * Opens a NapatechWorks session and lists every Napatech port with its
 * name, live link state, link speed, MTU and link-layer type.
 *
 * Start here
 * ----------
 * main()   opens NapatechWorks and prints the Napatech port list
 *
 * See also
 * --------
 * <sly/networks/napatech.h>
 * cpp/ex870_napatech_ports.cpp
 */

#include <stdint.h>
#include <stdio.h>

#include <sly/common/version.h>
#include <sly/networks/napatech.h>
#include <sly/networks/works.h>
#include <sly/protocol/core/l2_frame_type.h>
#include <sly/protocol/core/address/mac_address.h>

int main(void)
{

    sly_error_info_t info;
    sly_error_info_init(&info);
    sly_networks_t *w = sly_napatech_open("ex870", SLY_VERSION, NULL, &info);
    if (w == NULL) {
        fprintf(stderr, "ex870: cannot open Napatech session: %s\n", info.message);
        return 1;
    }

    uint32_t n = sly_networks_port_count(w);
    printf("ex870: %u Napatech port%s\n", n, n == 1u ? "" : "s");
    for (uint32_t i = 0u; i < n; i++) {
        sly_port_info_t pi;
        sly_port_info_init(&pi);
        if (sly_networks_port_info(w, i, &pi, &info) != SLY_OK) {
            fprintf(stderr, "ex870: port %u: %s\n", i, info.message);
            continue;
        }
        char mac[SLY_MAC_ADDR_STR_MAX];
        sly_mac_address_format(pi.mac_address, mac, sizeof mac);
        printf("  port %u: %-8s link=%s speed=%u Mbps mtu=%u l2=%s mac=%s\n", pi.port_id, pi.name,
               pi.link_up ? "up" : "down", pi.link_speed_mbps, pi.mtu, sly_l2_frame_name(pi.l2_type),
               pi.mac_address_present ? mac : "-");
    }

    sly_networks_close(w);
    return 0;
}
