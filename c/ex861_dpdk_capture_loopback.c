/*
 * Sly Technologies SDK - example ex861: DPDK capture loopback (C)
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
 * Shows a basic DPDK transmit and capture loopback without privileges. The
 * DPDK environment abstraction layer (EAL) starts with --no-huge --no-pci
 * --no-telemetry and the net_ring0 virtual device. A Capture
 * on net_ring0 delivers received frames to a PacketChannel, and a Transmit
 * on the same port sends Ethernet / IPv4 / UDP frames. The net_ring device
 * loops transmitted frames back to its own receive queue, so the capture
 * receives them as DPDK mbufs bound to packets without copying. The
 * example prints each packet's 1-based frame number, length and UDP
 * destination port.
 *
 * Start here
 * ----------
 * main()   sends frames on net_ring0 and prints the captured packets
 *
 * See also
 * --------
 * <sly/networks/dpdk.h>
 * <sly/networks/capture.h>
 * cpp/ex861_dpdk_capture_loopback.cpp
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/dpdk.h>
#include <sly/networks/transmit.h>
#include <sly/networks/runtime.h>
#include <sly/networks/works.h>
#include <sly/protocol/core/packet.h>
#include <sly/protocol/core/wire_frames.h>

#define FRAME_COUNT  4u
#define FRAME_LENGTH 60u

static const char *const kEalArgs[] = {
    "--no-huge", "--no-pci", "--no-telemetry",
};
static const char *const kVdevs[] = {"net_ring0"};

int main(void)
{

    sly_dpdk_settings_t settings;
    sly_dpdk_settings_init(&settings);
    settings.eal_argv = kEalArgs;
    settings.eal_argc = (uint32_t)(sizeof kEalArgs / sizeof kEalArgs[0]);
    settings.vdevs = kVdevs;
    settings.vdev_count = 1u;
    settings.tx_burst_size = 1u;

    sly_error_info_t info;
    sly_error_info_init(&info);
    sly_networks_t *w = sly_dpdk_open("ex861", SLY_VERSION, &settings, &info);
    if (w == NULL) {
        fprintf(stderr, "ex861: cannot open DPDK session: %s\n", info.message);
        return 1;
    }

    int rc = 1;
    sly_capture_t *cap = NULL;
    sly_transmit_t *tx = NULL;
    sly_packet_channel_t *rx = sly_networks_packet_channel(w, "rx", NULL, &info);
    sly_packet_channel_t *tx_ch = sly_networks_packet_channel(w, "tx", NULL, &info);
    sly_capture_builder_t *cb = sly_networks_capture(w, "cap", "net_ring0", &info);
    sly_transmit_builder_t *tb = sly_networks_transmit(w, "tx", &info);
    if (rx == NULL || tx_ch == NULL || cb == NULL || tb == NULL) {
        fprintf(stderr, "ex861: %s\n", info.message);
        goto done;
    }
    if (sly_capture_builder_assign_to(cb, rx, &info) != SLY_OK ||
        sly_capture_builder_apply(cb, &cap, &info) != SLY_OK) {
        fprintf(stderr, "ex861: cannot start capture: %s\n", info.message);
        goto done;
    }
    if (sly_transmit_builder_set_ports(tb, "net_ring0", &info) != SLY_OK ||
        sly_transmit_builder_assign_to(tb, tx_ch, &info) != SLY_OK ||
        sly_transmit_builder_apply(tb, &tx, &info) != SLY_OK) {
        fprintf(stderr, "ex861: cannot start transmit: %s\n", info.message);
        goto done;
    }

    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_get(tx_ch, &info);
        if (p == NULL) {
            fprintf(stderr, "ex861: cannot get transmit buffer: %s\n", info.message);
            goto done;
        }
        p->view.len = (uint32_t)sly_wire_frames_udp(
            sly_packet_data_mut(p), sly_packet_capacity(p), 5000u, (uint16_t)(9000u + i),
            (uint16_t)(FRAME_LENGTH - SLY_WIRE_FRAMES_UDP_HDR_LEN), 30u, 64u, 0u);
        if (sly_packet_channel_release(tx_ch, p, &info) != SLY_OK) {
            fprintf(stderr, "ex861: cannot transmit: %s\n", info.message);
            goto done;
        }
    }
    printf("ex861: transmitted %u frames on net_ring0\n", FRAME_COUNT);

    uint32_t got = 0u;
    for (int tries = 0; tries < 100 && got < FRAME_COUNT; tries++) {
        sly_packet_t *p = sly_packet_channel_try_get_timed(rx, 20000000LL, &info);
        if (p == NULL) {
            continue;
        }
        const uint8_t *d = p->view.data;
        printf("  frame %llu: length=%u udp dst port=%u\n", (unsigned long long)sly_packet_frame_number(p),
               sly_packet_length(p), d != NULL ? (unsigned)(d[36] << 8 | d[37]) : 0u);
        sly_packet_channel_release(rx, p, &info);
        got++;
    }
    printf("ex861: captured %u of %u frames\n", got, FRAME_COUNT);
    rc = got == FRAME_COUNT ? 0 : 1;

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
