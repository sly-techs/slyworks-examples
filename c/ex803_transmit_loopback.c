/*
 * Sly Technologies SDK - example ex803: transmit loopback (C)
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
 * Opens SimWorks and creates a single RX+TX VirtualPort. A Transmit service
 * acquires writable buffers via a PacketChannel, fills each buffer in-place
 * using sly_packet_data_mut() and sly_packet_descriptor_set_length(),
 * and releases it into the VirtualPort. A Capture worker on the same
 * VirtualPort receives and verifies every frame.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring (emulated
 *                                  here via an RX+TX VirtualPort)
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * The same Transmit and Capture pipeline runs unchanged on PcapWorks,
 * DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   transmits UDP frames into a VirtualPort and verifies loopback RX
 *
 * See also
 * --------
 * <sly/networks/sim.h>
 * <sly/networks/transmit.h>
 * cpp/ex803_transmit_loopback.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/executor.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/networks/transmit.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/payload/payload.h>
#include <sly/protocol/tcpip/tcpip.h>

#define FRAME_COUNT  5u
#define FRAME_LENGTH 60u

struct rx_ctx {
    uint32_t received;
};

/* Receives the looped-back frames and prints each one. */
static sly_err_t rx_worker(sly_task_t *task, sly_packet_channel_t *ch, void *arg)
{
    (void)task;
    struct rx_ctx *rc = (struct rx_ctx *)arg;
    sly_error_info_t err;
    sly_udp_t udp;
    sly_payload_t payload;

    sly_error_info_init(&err);
    sly_udp_init(&udp);
    sly_payload_init(&payload);

    while (sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        if (sly_packet_has_header(p, &udp.hdr) &&
            sly_header_payload(&udp.hdr, &payload, &err) == SLY_OK &&
            sly_payload_length(&payload) > 0u) {
            printf("received frame %u (%u bytes, UDP %u -> %u, sequence byte %u)\n",
                   rc->received, sly_packet_length(p),
                   sly_udp_src_port(&udp), sly_udp_dst_port(&udp),
                   sly_payload_data(&payload)[0]);
        } else {
            printf("received frame %u (%u bytes)\n", rc->received, sly_packet_length(p));
        }
        sly_packet_channel_release(ch, p, &err);
        rc->received++;
    }
    return SLY_OK;
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_capture_t *capture = NULL;
    sly_transmit_t *transmit = NULL;
    uint32_t sent = 0u;

    sly_error_info_init(&err);

    /* 1. Open SimWorks with the packet dissector enabled and create an RX+TX VirtualPort. */
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    sly_networks_t *sim = sly_sim_open("transmit-loopback", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);

    /* 2. Attach Capture and Transmit channels to sim0. */
    sly_packet_channel_t *rx_ch = sly_networks_packet_channel(sim, "rx-0", 0u, &err);
    sly_capture_builder_t *cb = sly_networks_capture(sim, "rx", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_assign_to(cb, rx_ch, &err);
    sly_capture_builder_apply(cb, &capture, &err);

    sly_packet_channel_t *tx_ch = sly_networks_packet_channel(sim, "tx-0", 0u, &err);
    sly_transmit_builder_t *tb = sly_networks_transmit(sim, "tx", &err);
    sly_transmit_builder_set_virtual_port(tb, sim0, &err);
    sly_transmit_builder_assign_to(tb, tx_ch, &err);
    if (sly_transmit_builder_apply(tb, &transmit, &err) != SLY_OK) {
        fprintf(stderr, "cannot start transmit: %s\n", err.message);
        sly_networks_close(sim);
        return 1;
    }

    /* 3. Start the receiver task. */
    struct rx_ctx rc = { 0u };
    sly_task_executor_t *executor = sly_networks_executor(sim, "receiver-%d", &err);
    sly_task_executor_fork(executor, "receiver", rx_ch, rx_worker, &rc, &err);

    /* 4. Fill transmit buffers with UDP frames and release them to sim0. */
    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        uint8_t frame[FRAME_LENGTH];
        size_t len = sly_sim_frame_udp(frame, sizeof frame, 6000u, 6001u,
                                            (uint16_t)(FRAME_LENGTH - 42u), 30u, 64u, (uint8_t)i);
        sly_packet_t *tx = sly_packet_channel_get(tx_ch, &err);
        if (tx == NULL) {
            fprintf(stderr, "cannot get transmit buffer: %s\n", err.message);
            break;
        }
        memcpy(sly_packet_data_mut(tx), frame, len);
        sly_packet_descriptor_t desc = sly_packet_get_descriptor(tx);
        sly_packet_descriptor_set_length(&desc, (uint32_t)len, &err);
        sly_packet_channel_release(tx_ch, tx, &err);
        sent++;
        printf("sent frame %u (%u bytes)\n", i, (uint32_t)len);
    }

    /* 5. Scheduled top-down shutdown cascades to capture, transmit, and executor;
          gentle shutdown drains the frames already looped back to the receiver. */
    sly_networks_shutdown_after(sim, 500000000LL, &err);
    sly_networks_await_terminated(sim, -1, &err);

    sly_virtual_port_stats_t stats;
    sly_virtual_port_stats_init(&stats);
    sly_virtual_port_stats(sim0, &stats, &err);
    printf("sim0 stats: tx=%llu, rx=%llu\n",
           (unsigned long long)stats.tx_packets, (unsigned long long)stats.rx_packets);
    printf("transmit loopback: %u sent, %u received\n", sent, rc.received);

    sly_task_executor_destroy(executor);
    sly_transmit_close(transmit);
    sly_capture_close(capture);
    sly_networks_close(sim);
    return 0;
}
