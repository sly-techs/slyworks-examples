/*
 * Sly Technologies SDK - example ex871: Napatech transmit and capture loopback (C)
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
 * Sends a small batch of Ethernet / IPv4 / UDP frames out of one Napatech
 * port and receives them on the Napatech port connected to it by a cable
 * loop. By default the frames go out of nt0 and arrive on nt4. A Transmit
 * on the transmit port sends frames built with sly_wire_frames_udp(),
 * and a Capture on the receive port delivers the received frames to a
 * PacketChannel. Each received frame is dissected and printed with its
 * 1-based frame number, length and IPv4 addresses and UDP ports.
 *
 * This example needs Napatech hardware with a cable loop between the two
 * ports and a running NTAPI service.
 *
 * Usage: ex871_napatech_loopback [tx-port] [rx-port]
 *   tx-port   Napatech transmit port name (default: nt0)
 *   rx-port   Napatech receive port name (default: nt4)
 *
 * Start here
 * ----------
 * main()   transmits frames on the transmit port and prints the frames
 *          received on the receive port
 *
 * See also
 * --------
 * <sly/networks/napatech.h>
 * <sly/networks/capture.h>
 * <sly/protocol/core/wire_frames.h>
 * cpp/ex871_napatech_loopback.cpp
 */

#include <stdint.h>
#include <stdio.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/napatech.h>
#include <sly/networks/runtime.h>
#include <sly/networks/settings.h>
#include <sly/networks/transmit.h>
#include <sly/networks/works.h>
#include <sly/protocol/core/address/ip4_address.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/core/wire_frames.h>
#include <sly/protocol/tcpip/ip4/ip4.h>
#include <sly/protocol/tcpip/udp/udp.h>

#define FRAME_COUNT  4u
#define FRAME_LENGTH 64u

int main(int argc, char **argv)
{
    const char *tx_port = argc > 1 ? argv[1] : "nt0";
    const char *rx_port = argc > 2 ? argv[2] : "nt4";

    sly_napatech_settings_t settings;
    sly_napatech_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);

    sly_error_info_t info;
    sly_error_info_init(&info);
    sly_networks_t *w = sly_napatech_open("ex871", SLY_VERSION, &settings, &info);
    if (w == NULL) {
        fprintf(stderr, "ex871: cannot open Napatech session: %s\n", info.message);
        return 1;
    }

    int rc = 1;
    sly_capture_t *cap = NULL;
    sly_transmit_t *tx = NULL;
    sly_packet_channel_t *rx = sly_networks_packet_channel(w, "rx", NULL, &info);
    sly_packet_channel_t *tx_ch = sly_networks_packet_channel(w, "tx", NULL, &info);
    sly_capture_builder_t *cb = sly_networks_capture(w, "cap", rx_port, &info);
    sly_transmit_builder_t *tb = sly_networks_transmit(w, "tx", &info);

    if (sly_capture_builder_assign_to(cb, rx, &info) != SLY_OK ||
        sly_capture_builder_apply(cb, &cap, &info) != SLY_OK ||
        sly_transmit_builder_set_ports(tb, tx_port, &info) != SLY_OK ||
        sly_transmit_builder_assign_to(tb, tx_ch, &info) != SLY_OK ||
        sly_transmit_builder_apply(tb, &tx, &info) != SLY_OK) {
        fprintf(stderr, "ex871: cannot start capture and transmit: %s\n", info.message);
        goto done;
    }

    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_get(tx_ch, &info);
        p->view.len = (uint32_t)sly_wire_frames_udp(
            sly_packet_data_mut(p), sly_packet_capacity(p), 5000u, (uint16_t)(9000u + i),
            (uint16_t)(FRAME_LENGTH - SLY_WIRE_FRAMES_UDP_HDR_LEN), 30u, 64u, (uint8_t)i);
        sly_packet_channel_release(tx_ch, p, &info);
    }
    printf("ex871: transmitted %u frames on %s\n", FRAME_COUNT, tx_port);

    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_get(rx, &info);
        sly_ip4_t ip4;
        sly_udp_t udp;
        sly_ip4_init(&ip4);
        sly_udp_init(&udp);
        if (sly_packet_has_header(p, &ip4.hdr) && sly_packet_has_header(p, &udp.hdr)) {
            char src_ip[32];
            char dst_ip[32];
            sly_ip4_address_format_u32(sly_ip4_src(&ip4), src_ip, sizeof src_ip);
            sly_ip4_address_format_u32(sly_ip4_dst(&ip4), dst_ip, sizeof dst_ip);
            printf("  frame %llu: length=%u %s:%u -> %s:%u\n",
                   (unsigned long long)sly_packet_frame_number(p), sly_packet_length(p), src_ip,
                   (unsigned)sly_udp_src_port(&udp), dst_ip, (unsigned)sly_udp_dst_port(&udp));
        } else {
            printf("  frame %llu: length=%u\n", (unsigned long long)sly_packet_frame_number(p),
                   sly_packet_length(p));
        }
        sly_packet_channel_release(rx, p, &info);
    }
    printf("ex871: received %u frames on %s\n", FRAME_COUNT, rx_port);
    rc = 0;

done:
    if (tx != NULL) {
        sly_transmit_shutdown(tx);
        sly_transmit_close(tx);
    }
    if (cap != NULL) {
        sly_capture_shutdown(cap);
        sly_capture_close(cap);
    }
    sly_networks_close(w);
    return rc;
}
