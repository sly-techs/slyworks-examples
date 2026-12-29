/*
 * Sly Technologies SDK - example ex840: libpcap devices and pcap dump (C)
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
 * Opens a PcapWorks session, enumerates host
 * capture devices, and writes four synthetic Ethernet frames into a temporary
 * .pcap file with sly_pcap_dump_t, reporting packet and byte counts
 * before removing the temporary file.
 *
 * Start here
 * ----------
 * main()   enumerates libpcap devices and writes a temporary .pcap file
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/networks/sim_frames.h>
 * cpp/ex840_pcap_devices_and_dump.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/protocol/core/address/mac_address.h>
#include <sly/networks/sim_frames.h>

int main(void)
{
    sly_error_info_t err;
    char path[256];

    sly_error_info_init(&err);
    snprintf(path, sizeof path, "/tmp/sly_c_ex840_%ld.pcap", (long)getpid());

    /* 1. Open PcapWorks. */
    sly_networks_t *pcap = sly_pcap_open("pcap-devices-dump", SLY_VERSION, NULL, &err);
    if (pcap == NULL) {
        return 1;
    }

    /* 2. Enumerate host capture devices exposed as ports. */
    uint32_t port_count = sly_networks_port_count(pcap);
    printf("pcap backend '%s': %u host device(s)\n",
           sly_networks_backend_name(pcap), port_count);
    for (uint32_t i = 0; i < port_count && i < 8u; i++) {
        sly_port_info_t pi;
        char mac[SLY_MAC_ADDR_STR_MAX];
        sly_port_info_init(&pi);
        if (sly_networks_port_info(pcap, i, &pi, &err) == SLY_OK) {
            sly_mac_address_format(pi.mac_address, mac, sizeof mac);
            printf("  port[%u] name='%s' flags=0x%x mac=%s\n", i, pi.name, pi.flags,
                   pi.mac_address_present ? mac : "-");
        }
    }

    /* 3. Write synthetic Ethernet frames into a temporary .pcap file. */
    sly_pcap_dump_t *dump = sly_pcap_dump_open(
        path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DEFAULT_SNAPLEN, &err);

    if (dump != NULL) {
        uint8_t buf[256];
        const uint64_t ts_base = 1700000000000000000ULL;
        size_t len;

        len = sly_sim_frame_tcp(buf, sizeof buf, 40000u, 443u, 16u, 10u, 64u, 1u);
        sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base, 0u, &err);

        len = sly_sim_frame_udp(buf, sizeof buf, 5000u, 5001u, 18u, 20u, 64u, 2u);
        sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base + 1000000000ULL, 0u, &err);

        len = sly_sim_frame_dns(buf, sizeof buf, NULL, NULL, 49153u, 53u, "example.com", SLY_SIM_FRAME_NO_VLAN);
        sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base + 2000000000ULL, 0u, &err);

        len = sly_sim_frame_http_get(buf, sizeof buf, NULL, NULL, 50000u, "example.com", "/");
        sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base + 3000000000ULL, 0u, &err);

        sly_pcap_dump_flush(dump);
        uint64_t pkts = sly_pcap_dump_packet_count(dump);
        uint64_t bytes = sly_pcap_dump_byte_count(dump);
        printf("pcap dump: %llu packets, %llu bytes written\n",
               (unsigned long long)pkts, (unsigned long long)bytes);
        sly_pcap_dump_close(dump);
    }

    sly_networks_shutdown(pcap);
    sly_networks_await_terminated(pcap, 5000000000LL, &err);
    sly_networks_close(pcap);
    unlink(path);

    return 0;
}
