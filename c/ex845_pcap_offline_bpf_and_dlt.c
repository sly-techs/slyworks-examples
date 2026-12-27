/*
 * Sly Technologies SDK - example ex845: offline pcap with a BPF filter and DLT selection (C)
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
 * Writes three TCP and two UDP frames to a temporary .pcap file, then reads
 * it offline four times: with the link-layer type detected from the file
 * header, with an explicit SLY_PCAP_DLT_EN10MB override, with the
 * portable packet filter PacketFilter ip4().tcp() set on the Capture builder,
 * and with the native BPF filter "tcp" as a per-capture backend option.
 * Each capture runs a ProtocolStack (Ethernet, IPv4, TCP, UDP) and the
 * example checks the dissected TCP and UDP counts. The temporary file is
 * removed at the end, and no root permission is needed.
 *
 * Start here
 * ----------
 * main()   reads an offline .pcap with DLT auto-detection, a DLT override, a packet filter, and a BPF filter
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/protocol/core/packet_filter.h>
 * <sly/protocol/core/stack/protocol_stack.h>
 * cpp/ex845_pcap_offline_bpf_and_dlt.cpp
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/l2_frame_type.h>
#include <sly/protocol/core/packet_filter.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/tcpip/dissector.h>
#include <sly/protocol/tcpip/tcpip.h>

#define TS_BASE 1700000000000000000ULL

typedef struct counts {
    uint32_t packets;
    uint32_t tcp;
    uint32_t udp;
} counts_t;

/* Reads the offline port to its end and counts TCP and UDP packets. */
static counts_t read_offline(sly_networks_t *pcap, uint32_t port, const char *label, const char *bpf,
                             const sly_packet_filter_t *filter)
{
    counts_t c = {0u, 0u, 0u};
    sly_error_info_t err;
    char name[64];
    sly_error_info_init(&err);

    snprintf(name, sizeof name, "rx-%s", label);
    sly_packet_channel_t *ch = sly_networks_packet_channel(pcap, name, NULL, &err);

    sly_protocol_stack_t stack;
    sly_protocol_stack_init(&stack);

    snprintf(name, sizeof name, "cap-%s", label);
    sly_capture_builder_t *cb = sly_networks_capture_port(pcap, name, port, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_builder_using_stack(cb, &stack, &err);
    if (filter != NULL) {
        /*
         * Portable packet filter. The builder keeps its own copy, so filter
         * may be destroyed right after this call.
         */
        sly_capture_builder_filter(cb, filter, &err);
    }
    if (bpf != NULL) {
        /* Native per-capture BPF filter, applied in configure order when the capture opens. */
        sly_capture_builder_add_backend_option(
                  cb, SLY_PCAP_OPTION_BPF_FILTER, bpf, (uint32_t)strlen(bpf), &err);
    }
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    /* Block in get() until a packet arrives; the end of the file ends the channel. */
    while (sly_packet_channel_is_active(ch)) {
        sly_error_info_init(&err);
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        sly_tcp_t tcp;
        sly_udp_t udp;
        sly_tcp_init(&tcp);
        sly_udp_init(&udp);
        int has_tcp = sly_packet_has_header(p, &tcp.hdr) ? 1 : 0;
        int has_udp = sly_packet_has_header(p, &udp.hdr) ? 1 : 0;
        c.tcp += has_tcp ? 1u : 0u;
        c.udp += has_udp ? 1u : 0u;
        printf("  %s #%u %u B  %s\n", label, c.packets + 1u, sly_packet_length(p),
               has_tcp ? "TCP" : (has_udp ? "UDP" : "other"));
        sly_packet_channel_release(ch, p, &err);
        c.packets++;
        if (c.packets == 5u) {
            break;
        }
    }
    return c;
}

static sly_networks_t *open_pcap(const char *name, sly_error_info_t *err)
{
    sly_pcap_settings_t settings;
    sly_pcap_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    return sly_pcap_open(name, SLY_VERSION, &settings, err);
}

static void close_pcap(sly_networks_t *pcap)
{
    sly_error_info_t err;
    sly_error_info_init(&err);
    sly_networks_shutdown(pcap);
    sly_networks_await_terminated(pcap, 5000000000LL, &err);
    sly_networks_close(pcap);
}

int main(void)
{
    sly_error_info_t err;
    char path[256];
    uint8_t buf[512];
    sly_error_info_init(&err);
    snprintf(path, sizeof path, "/tmp/sly_c_ex845_%ld.pcap", (long)getpid());
    sly_protocol_tcpip_register_stack_layers();

    /* 1. Write three TCP and two UDP frames to a temporary .pcap file. */
    sly_pcap_dump_t *dump = sly_pcap_dump_open(
        path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DUMP_DEFAULT_SNAPLEN, &err);
    if (dump == NULL) {
        return 1;
    }
    size_t len;
    len = sly_sim_frame_tcp(buf, sizeof buf, 41000u, 8080u, 16u, 10u, 64u, 1u);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, TS_BASE, 0u, &err);
    len = sly_sim_frame_udp(buf, sizeof buf, 6000u, 6001u, 1u, 64u, 60u, 30u);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, TS_BASE + 1000000000ULL, 0u, &err);
    len = sly_sim_frame_tcp(buf, sizeof buf, 41001u, 8080u, 16u, 11u, 64u, 2u);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, TS_BASE + 2000000000ULL, 0u, &err);
    len = sly_sim_frame_udp(buf, sizeof buf, 6002u, 6003u, 2u, 64u, 68u, 30u);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, TS_BASE + 3000000000ULL, 0u, &err);
    len = sly_sim_frame_tcp(buf, sizeof buf, 41002u, 8080u, 16u, 12u, 64u, 3u);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, TS_BASE + 4000000000ULL, 0u, &err);
    sly_pcap_dump_close(dump);

    /* 2. Link-layer type detected from the file header, then an explicit override. */
    sly_networks_t *pcap = open_pcap("pcap-bpf-dlt", &err);
    if (pcap == NULL) {
        unlink(path);
        return 1;
    }
    uint32_t p_auto = sly_pcap_open_offline(pcap, path, &err);
    sly_port_info_t pi;
    pi.struct_size = sizeof pi;
    sly_networks_port_info(pcap, p_auto, &pi, &err);
    printf("auto DLT: dlt=%d l2=%s\n", sly_pcap_dlt_from_l2_type((uint8_t)pi.l2_type),
           sly_l2_frame_name((uint8_t)pi.l2_type));
    counts_t a = read_offline(pcap, p_auto, "auto", NULL, NULL);

    uint32_t p_ovr = sly_pcap_open_offline_with_dlt(pcap, path, SLY_PCAP_DLT_EN10MB, &err);
    sly_port_info_t po;
    po.struct_size = sizeof po;
    sly_networks_port_info(pcap, p_ovr, &po, &err);
    printf("override DLT: dlt=%d l2=%s\n", sly_pcap_dlt_from_l2_type((uint8_t)po.l2_type),
           sly_l2_frame_name((uint8_t)po.l2_type));
    counts_t o = read_offline(pcap, p_ovr, "override", NULL, NULL);
    close_pcap(pcap);

    /* 3. Portable packet filter ip4().tcp() on the Capture builder. */
    sly_networks_t *flt_pcap = open_pcap("pcap-filter", &err);
    counts_t f = {0u, 0u, 0u};
    if (flt_pcap != NULL) {
        sly_packet_filter_t *tcp_filter = sly_packet_filter_create(&err);
        if (tcp_filter != NULL) {
            sly_packet_filter_add_ip4(tcp_filter, &err);
            sly_packet_filter_add_tcp(tcp_filter, &err);
            char bpf_text[64];
            size_t bpf_len = 0u;
            sly_packet_filter_to_bpf(tcp_filter, bpf_text, sizeof bpf_text, &bpf_len, &err);
            printf("packet filter: bpf \"%s\"\n", bpf_text);
            uint32_t p_flt = sly_pcap_open_offline(flt_pcap, path, &err);
            f = read_offline(flt_pcap, p_flt, "filter-tcp", NULL, tcp_filter);
            sly_packet_filter_destroy(tcp_filter);
        }
        close_pcap(flt_pcap);
    }

    /* 4. Native BPF filter "tcp" as a per-capture option on the Capture builder. */
    sly_networks_t *bpf_pcap = open_pcap("pcap-bpf", &err);
    counts_t b = {0u, 0u, 0u};
    if (bpf_pcap != NULL) {
        uint32_t p_bpf = sly_pcap_open_offline(bpf_pcap, path, &err);
        b = read_offline(bpf_pcap, p_bpf, "bpf-tcp", "tcp", NULL);
        close_pcap(bpf_pcap);
    }
    unlink(path);

    printf("pcap offline bpf and dlt: auto %u (tcp=%u udp=%u), override %u (tcp=%u udp=%u), "
           "filter ip4().tcp() %u (tcp=%u udp=%u), bpf \"tcp\" %u (tcp=%u udp=%u)\n",
           a.packets, a.tcp, a.udp, o.packets, o.tcp, o.udp, f.packets, f.tcp, f.udp,
           b.packets, b.tcp, b.udp);
    return 0;
}
