/*
 * Sly Technologies SDK - example ex860: DPDK port listing and information (C)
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
 *
 * Overview
 * --------
 * Opens a DpdkWorks session and lists every DPDK Ethernet port with its
 * name, link state, link speed, MTU and link-layer type. Without arguments
 * the example runs without privileges: it starts the DPDK environment
 * abstraction layer (EAL) with --no-huge --no-pci
 * --no-telemetry and the net_ring0 virtual device. With --live it uses the
 * default EAL arguments, which probe the PCI devices bound to a DPDK
 * driver and normally need hugepages and device permissions.
 *
 * Start here
 * ----------
 * main()   opens DpdkWorks and prints the DPDK port list
 *
 * See also
 * --------
 * <sly/networks/dpdk.h>
 * cpp/ex860_dpdk_ports.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/version.h>
#include <sly/networks/dpdk.h>
#include <sly/networks/works.h>
#include <sly/protocol/core/l2_frame_type.h>
#include <sly/protocol/core/address/mac_address.h>

static const char *const kEalArgs[] = {
    "--no-huge", "--no-pci", "--no-telemetry",
};
static const char *const kVdevs[] = {"net_ring0"};

int main(int argc, char **argv)
{
    bool live = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--live") == 0) {
            live = true;
        }
    }


    sly_dpdk_settings_t settings;
    sly_dpdk_settings_init(&settings);
    if (!live) {
        settings.eal_argv = kEalArgs;
        settings.eal_argc = (uint32_t)(sizeof kEalArgs / sizeof kEalArgs[0]);
        settings.vdevs = kVdevs;
        settings.vdev_count = 1u;
    }

    sly_error_info_t info;
    sly_error_info_init(&info);
    sly_networks_t *w = sly_dpdk_open("ex860", SLY_VERSION, &settings, &info);
    if (w == NULL) {
        fprintf(stderr, "ex860: cannot open DPDK session: %s\n", info.message);
        return 1;
    }

    uint32_t n = sly_networks_port_count(w);
    printf("ex860: %u DPDK port%s (%s)\n", n, n == 1u ? "" : "s", live ? "live" : "virtual devices");
    for (uint32_t i = 0u; i < n; i++) {
        sly_port_info_t pi;
        sly_port_info_init(&pi);
        if (sly_networks_port_info(w, i, &pi, &info) != SLY_OK) {
            fprintf(stderr, "ex860: port %u: %s\n", i, info.message);
            continue;
        }
        char mac[SLY_MAC_ADDR_STR_MAX];
        sly_mac_address_format(pi.mac_address, mac, sizeof mac);
        printf("  port %u: %-16s link=%s speed=%u Mbps mtu=%u l2=%s mac=%s\n", pi.port_id, pi.name,
               pi.link_up ? "up" : "down", pi.link_speed_mbps, pi.mtu, sly_l2_frame_name(pi.l2_type),
               pi.mac_address_present ? mac : "-");
    }

    sly_networks_close(w);
    return 0;
}
