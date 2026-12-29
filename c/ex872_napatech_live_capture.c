/*
 * Sly Technologies SDK - example ex872: Napatech live capture (C)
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
 * Captures and dissects live frames on one Napatech port, nt4 by default.
 * A Capture on the port delivers frames zero-copy from NTAPI network
 * buffers to a PacketChannel. The example reads a small number of frames
 * from the channel, prints each one's 1-based frame number, length and
 * IPv4, UDP or TCP addresses and ports, and releases it.
 *
 * This example needs Napatech hardware and a running NTAPI service.
 *
 * Usage: ex872_napatech_live_capture [port] [count]
 *   port    Napatech port name (default: nt4)
 *   count   number of frames to capture (default: 10)
 *
 * Start here
 * ----------
 * main()   captures frames on the Napatech port and prints them
 *
 * See also
 * --------
 * <sly/networks/napatech.h>
 * <sly/networks/capture.h>
 * cpp/ex872_napatech_live_capture.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/napatech.h>
#include <sly/networks/runtime.h>
#include <sly/networks/settings.h>
#include <sly/networks/port_filter.h>
#include <sly/networks/works.h>
#include <sly/protocol/core/address/ip4_address.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/tcpip/ip4/ip4.h>
#include <sly/protocol/tcpip/tcp/tcp.h>
#include <sly/protocol/tcpip/udp/udp.h>

int main(int argc, char **argv)
{
    const char *device = argc > 1 ? argv[1] : NULL;
    uint32_t count = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 10) : 10u;

    sly_napatech_settings_t settings;
    sly_napatech_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);

    sly_error_info_t info;
    sly_error_info_init(&info);
    sly_networks_t *w = sly_napatech_open("ex872", SLY_VERSION, &settings, &info);
    if (w == NULL) {
        fprintf(stderr, "ex872: cannot open Napatech session: %s\n", info.message);
        return 1;
    }

    /*
     * A port name given on the command line selects that port when it exists,
     * through match_if_present; otherwise the default port nt4 is used.
     */
    sly_port_filter_t filter;
    sly_port_info_t pi;
    sly_port_filter_init(&filter);
    sly_port_filter_set_match_if_present(&filter, device);
    sly_port_filter_set_name(&filter, "nt4");
    if (sly_networks_ports_filtered(w, &filter, &pi, 1u) == 0u) {
        fprintf(stderr, "ex872: no Napatech port to capture on\n");
        sly_networks_close(w);
        return 1;
    }
    const char *port = pi.name;

    int rc = 1;
    sly_capture_t *cap = NULL;
    sly_packet_channel_t *rx = sly_networks_packet_channel(w, "rx", NULL, &info);
    sly_capture_builder_t *cb = sly_networks_capture(w, "cap", port, &info);
    if (sly_capture_builder_assign_to(cb, rx, &info) != SLY_OK ||
        sly_capture_builder_apply(cb, &cap, &info) != SLY_OK) {
        fprintf(stderr, "ex872: cannot start capture on %s: %s\n", port, info.message);
        goto done;
    }
    printf("ex872: capturing %u frames on %s\n", count, port);

    for (uint32_t i = 0u; i < count; i++) {
        sly_packet_t *p = sly_packet_channel_get(rx, &info);
        sly_ip4_t ip4;
        sly_udp_t udp;
        sly_tcp_t tcp;
        sly_ip4_init(&ip4);
        sly_udp_init(&udp);
        sly_tcp_init(&tcp);
        printf("  frame %llu: length=%u", (unsigned long long)sly_packet_frame_number(p),
               sly_packet_length(p));
        if (sly_packet_has_header(p, &ip4.hdr)) {
            char src_ip[32];
            char dst_ip[32];
            sly_ip4_address_format_u32(sly_ip4_src(&ip4), src_ip, sizeof src_ip);
            sly_ip4_address_format_u32(sly_ip4_dst(&ip4), dst_ip, sizeof dst_ip);
            if (sly_packet_has_header(p, &udp.hdr)) {
                printf(" UDP %s:%u -> %s:%u", src_ip, (unsigned)sly_udp_src_port(&udp), dst_ip,
                       (unsigned)sly_udp_dst_port(&udp));
            } else if (sly_packet_has_header(p, &tcp.hdr)) {
                printf(" TCP %s:%u -> %s:%u", src_ip, (unsigned)sly_tcp_src_port(&tcp), dst_ip,
                       (unsigned)sly_tcp_dst_port(&tcp));
            } else {
                printf(" IPv4 %s -> %s", src_ip, dst_ip);
            }
        }
        printf("\n");
        sly_packet_channel_release(rx, p, &info);
    }
    rc = 0;

done:
    if (cap != NULL) {
        sly_capture_shutdown(cap);
        sly_capture_close(cap);
    }
    sly_networks_close(w);
    return rc;
}
