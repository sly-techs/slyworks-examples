/*
 * Sly Technologies SDK - example ex843: live capture to a pcap dump (C)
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
 * Opens a live libpcap capture on a host device and writes every captured
 * packet to a .pcap file. Usage: [iface] [out.pcap] [max_packets]. Without an
 * interface the first link-up non-loopback live port is used; the output file
 * defaults to /tmp/sly_live_capture.pcap and the limit to 10 packets. The
 * capture stops after max_packets packets or after 2 seconds, whichever comes
 * first.
 *
 * Start here
 * ----------
 * main()   selects a live port, captures packets, and writes them to a .pcap file
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * cpp/ex843_pcap_live_to_dump.cpp
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/protocol/core/l2_frame_type.h>

#define DEFAULT_OUT_PATH "/tmp/sly_live_capture.pcap"
#define DEFAULT_MAX_PACKETS 10u
#define CAPTURE_TIMEOUT_NS 2000000000LL

static bool is_loopback(const char *name)
{
    return strcmp(name, "lo") == 0 || strcmp(name, "lo0") == 0;
}

/* Prefers a link-up non-loopback live port, then any link-up live port, then the first port. */
static bool select_port(sly_networks_t *pcap, uint32_t *port, char *name, size_t name_size,
                        sly_error_info_t *err)
{
    uint32_t count = sly_networks_port_count(pcap);
    int live_up = -1;
    for (uint32_t i = 0; i < count; i++) {
        sly_port_info_t pi;
        pi.struct_size = sizeof pi;
        if (sly_networks_port_info(pcap, i, &pi, err) != SLY_OK) {
            continue;
        }
        bool live = (pi.flags & SLY_PCAP_PORT_F_OFFLINE) == 0u;
        if (live && pi.link_up && !is_loopback(pi.name)) {
            *port = i;
            snprintf(name, name_size, "%s", pi.name);
            return true;
        }
        if (live && pi.link_up && live_up < 0) {
            live_up = (int)i;
        }
    }
    int pick = live_up >= 0 ? live_up : (count > 0u ? 0 : -1);
    if (pick < 0) {
        return false;
    }
    sly_port_info_t pi;
    pi.struct_size = sizeof pi;
    if (sly_networks_port_info(pcap, (uint32_t)pick, &pi, err) != SLY_OK) {
        return false;
    }
    *port = (uint32_t)pick;
    snprintf(name, name_size, "%s", pi.name);
    return true;
}

static bool find_port(sly_networks_t *pcap, const char *iface, uint32_t *port, sly_error_info_t *err)
{
    uint32_t count = sly_networks_port_count(pcap);
    for (uint32_t i = 0; i < count; i++) {
        sly_port_info_t pi;
        pi.struct_size = sizeof pi;
        if (sly_networks_port_info(pcap, i, &pi, err) == SLY_OK && strcmp(pi.name, iface) == 0) {
            *port = i;
            return true;
        }
    }
    return false;
}

int main(int argc, char **argv)
{
    sly_error_info_t err;
    sly_error_info_init(&err);

    if (argc > 4) {
        fprintf(stderr, "usage: %s [iface] [out.pcap] [max_packets]\n", argv[0]);
        return 2;
    }
    const char *out_path = argc > 2 ? argv[2] : DEFAULT_OUT_PATH;
    uint32_t max_packets = DEFAULT_MAX_PACKETS;
    if (argc > 3) {
        char *end = NULL;
        errno = 0;
        unsigned long v = strtoul(argv[3], &end, 10);
        if (errno != 0 || end == argv[3] || *end != '\0' || v == 0ul || v > UINT32_MAX) {
            fprintf(stderr, "invalid max_packets '%s'\n", argv[3]);
            return 2;
        }
        max_packets = (uint32_t)v;
    }

    sly_networks_t *pcap = sly_pcap_open("pcap-live-to-dump", SLY_VERSION, NULL, &err);
    if (pcap == NULL) {
        fprintf(stderr, "sly_pcap_open failed: %s\n", err.message);
        return 1;
    }

    uint32_t port = 0u;
    char iface[SLY_PORT_NAME_MAX];
    if (argc > 1) {
        snprintf(iface, sizeof iface, "%s", argv[1]);
        if (!find_port(pcap, iface, &port, &err)) {
            fprintf(stderr, "no libpcap device named '%s'\n", iface);
            sly_networks_close(pcap);
            return 1;
        }
    } else if (!select_port(pcap, &port, iface, sizeof iface, &err)) {
        printf("no libpcap capture devices found on this host\n");
        sly_networks_close(pcap);
        return 0;
    }
    printf("live capture on '%s' (port %u), up to %u packet(s) or 2 seconds\n", iface, port, max_packets);

    /* Activate the live capture before creating the output file. */
    sly_packet_channel_t *ch = sly_networks_packet_channel(pcap, "rx-live", NULL, &err);
    sly_capture_builder_t *cb = ch != NULL ? sly_networks_capture_port(pcap, "cap-live", port, &err) : NULL;
    sly_capture_t *cap = NULL;
    sly_err_t rc = SLY_ERR_INTERNAL;
    if (cb != NULL) {
        if (sly_capture_builder_assign_to(cb, ch, &err) == SLY_OK) {
            rc = sly_capture_builder_apply(cb, &cap, &err);
        } else {
            sly_capture_builder_free(cb);
        }
    }
    if (rc != SLY_OK) {
        fprintf(stderr, "cannot start live capture on %s: %s\n", iface, err.message);
        sly_networks_close(pcap);
        return 1;
    }

    sly_port_info_t pi;
    pi.struct_size = sizeof pi;
    if (sly_networks_port_info(pcap, port, &pi, &err) != SLY_OK ||
        pi.l2_type == SLY_L2_FRAME_UNKNOWN) {
        pi.l2_type = SLY_L2_FRAME_ETHERNET;
    }
    sly_pcap_dump_t *dump = sly_pcap_dump_open_l2(
        out_path, (uint8_t)pi.l2_type, SLY_PCAP_DEFAULT_SNAPLEN, &err);
    if (dump == NULL) {
        fprintf(stderr, "cannot open '%s' for writing: %s\n", out_path, err.message);
        sly_networks_close(pcap);
        return 1;
    }

    uint32_t got = 0u;
    if (dump != NULL) {
        sly_networks_shutdown_after(pcap, CAPTURE_TIMEOUT_NS, &err);
        while (got < max_packets) {
            sly_error_info_init(&err);
            /* Block in get() until a packet arrives or the scheduled shutdown ends the capture. */
            sly_packet_t *p = sly_packet_channel_get(ch, &err);
            if (p == NULL) {
                break;
            }
            sly_pcap_dump_write(dump, p, &err);
            sly_packet_channel_release(ch, p, &err);
            got++;
        }
    }

    sly_networks_shutdown(pcap);
    while (sly_packet_channel_is_active(ch)) {
        sly_error_info_init(&err);
        sly_packet_t *q = sly_packet_channel_get(ch, &err);
        if (q == NULL) {
            break;
        }
        sly_packet_channel_release(ch, q, &err);
    }
    sly_networks_await_terminated(pcap, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_networks_close(pcap);

    sly_pcap_dump_flush(dump);
    printf("pcap live to dump: %llu packet(s), %llu byte(s) written to %s\n",
           (unsigned long long)sly_pcap_dump_packet_count(dump),
           (unsigned long long)sly_pcap_dump_byte_count(dump), out_path);
    sly_pcap_dump_close(dump);
    return 0;
}
