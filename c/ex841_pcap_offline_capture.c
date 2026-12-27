/*
 * Sly Technologies SDK - example ex841: libpcap offline capture and descriptors (C)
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
 * Writes four synthetic frames to a temporary .pcap file with PcapDump, opens
 * that file as a read-only offline port on PcapWorks, captures every packet
 * until clean EOF, and inspects both the native libpcap descriptor
 * (SLY_DESCRIPTOR_PCAP_PADDED) and the portable SlyWorks descriptor
 * (SLY_DESCRIPTOR_TYPE2) on each packet.
 *
 * Start here
 * ----------
 * main()   writes a .pcap file, reads it back offline, and inspects descriptors
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/protocol/core/descriptor/descriptor.h>
 * cpp/ex841_pcap_offline_capture.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/l2_frame_type.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/descriptor/descriptor_type1.h>
#include <sly/protocol/core/descriptor/descriptor_type2.h>

#define FRAME_COUNT 4u

int main(void)
{
    sly_error_info_t err;
    char path[256];
    const uint64_t ts_base = 1700000000000000000ULL;

    sly_error_info_init(&err);
    snprintf(path, sizeof path, "/tmp/sly_c_ex841_%ld.pcap", (long)getpid());

    /* 1. Write a deterministic temporary .pcap file with nanosecond timestamps. */
    sly_pcap_dump_t *dump = sly_pcap_dump_open(
        path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DEFAULT_SNAPLEN, &err);
    if (dump == NULL) {
        return 1;
    }

    for (uint32_t i = 0; i < FRAME_COUNT; i++) {
        uint8_t buf[128];
        size_t len = sly_sim_frame_udp(buf, sizeof buf, (uint16_t)(6000u + i), 6001u, 18u, 30u, 64u, (uint8_t)i);
        uint32_t wire = (i == FRAME_COUNT - 1u) ? (uint32_t)(len + 40u) : (uint32_t)len;
        uint64_t ts = ts_base + (uint64_t)i * 1000000000ULL + 123ULL;
        sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts, wire, &err);
    }
    sly_pcap_dump_close(dump);

    /* 2. Open PcapWorks and attach the .pcap file as a read-only offline port. */
    sly_networks_t *pcap = sly_pcap_open("pcap-offline-capture", SLY_VERSION, NULL, &err);
    if (pcap == NULL) {
        unlink(path);
        return 1;
    }

    uint32_t port = sly_pcap_open_offline(pcap, path, &err);
    sly_port_info_t pi;
    pi.struct_size = sizeof pi;
    sly_networks_port_info(pcap, port, &pi, &err);

    /* 3. Capture from the offline port until clean EOF and inspect both descriptors. */
    sly_packet_channel_t *ch = sly_networks_packet_channel(pcap, "rx-offline", NULL, &err);

    sly_capture_builder_t *cb = sly_networks_capture_port(pcap, "cap-offline", port, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    uint32_t got = 0u;
    int eof_seen = 0;
    /* Block in get() until a packet arrives; the end of the file ends the channel. */
    while (sly_packet_channel_is_active(ch)) {
        sly_error_info_init(&err);
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            eof_seen = err.status == SLY_ERR_END_OF_STREAM || err.status == SLY_ERR_SHUTDOWN;
            break;
        }

        uint32_t native_type = sly_packet_native_descriptor_type(p);
        uint32_t native_len = sly_packet_native_descriptor_length(p);
        const sly_pcap_pkthdr_t *nh =
            (const sly_pcap_pkthdr_t *)sly_packet_native_descriptor(p);

        uint32_t portable_type = sly_packet_sly_descriptor_type(p);
        uint32_t portable_len = sly_packet_sly_descriptor_length(p);
        const sly_descriptor_type1_wire_t *dw =
            (const sly_descriptor_type1_wire_t *)sly_packet_sly_descriptor(p);

        if (nh != NULL && dw != NULL && got < FRAME_COUNT) {
            printf("  #%u native[type=%u len=%u ts=%lld.%09lld cap=%u wire=%u]  "
                   "sly[type=%u len=%u ts=%llu cap=%u wire=%u]\n",
                   got + 1u,
                   native_type, native_len,
                   (long long)nh->ts_sec, (long long)nh->ts_frac, nh->caplen, nh->len,
                   portable_type, portable_len,
                   (unsigned long long)dw->timestamp, dw->caplen, dw->wirelen);
        }

        sly_packet_channel_release(ch, p, &err);
        got++;
    }

    sly_networks_shutdown(pcap);
    sly_networks_await_terminated(pcap, 5000000000LL, &err);
    sly_capture_close(cap);
    sly_networks_close(pcap);
    unlink(path);

    printf("pcap offline capture: %u packets (EOF=%d)\n",
           got, eof_seen);
    return 0;
}
