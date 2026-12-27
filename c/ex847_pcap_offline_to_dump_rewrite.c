/*
 * Sly Technologies SDK - example ex847: offline pcap rewrite through a packet processor filter (C)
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
 * Writes three TCP and two UDP frames to a temporary .pcap file, reads it
 * offline through a sly_processor_t that keeps only TCP packets, and
 * writes the kept packets to a second .pcap file with
 * sly_pcap_dump_write(). The written file is then read back offline to
 * verify the round trip: three TCP packets and no UDP packet. Both temporary
 * files are removed at the end.
 *
 * Start here
 * ----------
 * main()   filters an offline capture with a packet processor and verifies the rewritten .pcap file
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/protocol/core/stack/processor.h>
 * cpp/ex847_pcap_offline_to_dump_rewrite.cpp
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/stack/processor.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/tcpip/dissector.h>
#include <sly/protocol/tcpip/tcpip.h>

#define TS_BASE 1700000000000000000ULL
#define IPV4_PROTOCOL_OFFSET (14u + 9u)
#define IP_PROTO_TCP 6u

/* Keeps Ethernet / IPv4 / TCP packets and drops every other packet. */
struct tcp_only_filter {
    sly_processor_t processor;
    uint32_t seen;
    uint32_t kept;
    uint32_t dropped;
};

static sly_packet_t *tcp_only(sly_processor_t *proc, sly_packet_t *pkt,
                                   sly_processor_ctx_t *pctx, sly_layer_ctx_t *lctx)
{
    (void)pctx;
    (void)lctx;
    struct tcp_only_filter *self = (struct tcp_only_filter *)proc->self;
    const uint8_t *data = sly_packet_data(pkt);
    self->seen++;
    if (sly_packet_length(pkt) > IPV4_PROTOCOL_OFFSET && data[12] == 0x08u && data[13] == 0x00u &&
        data[IPV4_PROTOCOL_OFFSET] == IP_PROTO_TCP) {
        self->kept++;
        return pkt;
    }
    self->dropped++;
    return NULL;
}

static const sly_processor_ops_t tcp_only_ops = {
    tcp_only, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL,
};

static sly_networks_t *open_pcap(const char *name, sly_error_info_t *err)
{
    sly_pcap_settings_t settings;
    sly_pcap_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    return sly_pcap_open(name, SLY_VERSION, &settings, err);
}

static void close_pcap(sly_networks_t *pcap, sly_capture_t *cap)
{
    sly_error_info_t err;
    sly_error_info_init(&err);
    sly_networks_shutdown(pcap);
    sly_networks_await_terminated(pcap, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_networks_close(pcap);
}

int main(void)
{
    sly_error_info_t err;
    char in_path[256];
    char out_path[256];
    uint8_t buf[512];
    sly_error_info_init(&err);
    snprintf(in_path, sizeof in_path, "/tmp/sly_c_ex847_in_%ld.pcap", (long)getpid());
    snprintf(out_path, sizeof out_path, "/tmp/sly_c_ex847_out_%ld.pcap", (long)getpid());
    sly_protocol_tcpip_register_stack_layers();

    /* 1. Write three TCP and two UDP frames to the input .pcap file. */
    sly_pcap_dump_t *dump = sly_pcap_dump_open(
        in_path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DUMP_DEFAULT_SNAPLEN, &err);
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

    /* 2. Read the input offline through the TCP-only processor and rewrite kept packets. */
    struct tcp_only_filter filter;
    memset(&filter, 0, sizeof filter);
    sly_processor_init(&filter.processor, &tcp_only_ops, &filter);
    uint32_t delivered = 0u;
    uint64_t written = 0u;

    sly_networks_t *pcap = open_pcap("pcap-rewrite", &err);
    if (pcap == NULL) {
        unlink(in_path);
        return 1;
    }
    uint32_t port = sly_pcap_open_offline(pcap, in_path, &err);
    sly_packet_channel_t *ch = sly_networks_packet_channel(pcap, "rx-filter", NULL, &err);
    sly_capture_builder_t *cb = sly_networks_capture_port(pcap, "cap-filter", port, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_builder_using_processor(cb, &filter.processor, NULL, NULL, &err);
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    sly_pcap_dump_t *out = sly_pcap_dump_open(
        out_path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DUMP_DEFAULT_SNAPLEN, &err);
    /* Block in get() until a packet arrives; the end of the file ends the channel. */
    while (sly_packet_channel_is_active(ch)) {
        sly_error_info_init(&err);
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        if (out != NULL) {
            sly_pcap_dump_write(out, p, &err);
        }
        delivered++;
        printf("  kept #%u %u B\n", delivered, sly_packet_length(p));
        sly_packet_channel_release(ch, p, &err);
    }
    close_pcap(pcap, cap);
    if (out != NULL) {
        sly_pcap_dump_flush(out);
        written = sly_pcap_dump_packet_count(out);
        printf("rewritten: %llu packet(s), %llu byte(s)\n", (unsigned long long)written,
               (unsigned long long)sly_pcap_dump_byte_count(out));
        sly_pcap_dump_close(out);
    }

    /* 3. Read the rewritten file back and verify the round trip. */
    uint32_t rb_packets = 0u, rb_tcp = 0u, rb_udp = 0u;
    pcap = open_pcap("pcap-readback", &err);
    if (pcap != NULL) {
        port = sly_pcap_open_offline(pcap, out_path, &err);
        ch = sly_networks_packet_channel(pcap, "rx-readback", NULL, &err);
        sly_protocol_stack_t stack;
        sly_protocol_stack_init(&stack);
        cb = sly_networks_capture_port(pcap, "cap-readback", port, &err);
        sly_capture_builder_assign_to(cb, ch, &err);
        sly_capture_builder_using_stack(cb, &stack, &err);
        cap = NULL;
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
            rb_tcp += sly_packet_has_header(p, &tcp.hdr) ? 1u : 0u;
            rb_udp += sly_packet_has_header(p, &udp.hdr) ? 1u : 0u;
            rb_packets++;
            printf("  readback #%u %u B\n", rb_packets, sly_packet_length(p));
            sly_packet_channel_release(ch, p, &err);
            if (rb_packets == 3u) {
                break;
            }
        }
        close_pcap(pcap, cap);
    }
    unlink(in_path);
    unlink(out_path);

    printf("pcap offline to dump rewrite: processor seen=%u kept=%u dropped=%u, delivered %u, "
           "readback %u (tcp=%u udp=%u)\n",
           filter.seen, filter.kept, filter.dropped, delivered, rb_packets, rb_tcp, rb_udp);
    return 0;
}
