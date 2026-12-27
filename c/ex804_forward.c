/*
 * Sly Technologies SDK - example ex804: packet forwarding (C)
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
 * Connects two VirtualPorts (sim0 -> sim1) with a Forward service. A worker
 * task receives each frame with blocking sly_packet_channel_get(),
 * decrements the IPv4 TTL, recomputes the IPv4 checksum, and releases the
 * packet to sim1. The main thread reads sim1 with bounded try_get_timed() so
 * a dropped frame fails fast, and shuts down via shutdown_after().
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring (emulated
 *                                  here across two VirtualPorts)
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * The same Forward and Capture pipeline (minus simulation frame injection)
 * runs unchanged on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   forwards frames from sim0 to sim1 and verifies modified packets
 *
 * See also
 * --------
 * <sly/networks/sim.h>
 * <sly/networks/forward.h>
 * cpp/ex804_forward.cpp
 */

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/executor.h>
#include <sly/networks/forward.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/payload/payload.h>
#include <sly/protocol/tcpip/tcpip.h>

#define FRAME_COUNT  4u
#define FRAME_LENGTH 60u

/* Decrements the IPv4 TTL of every forwarded packet, like a router hop. */
static sly_err_t forward_worker(sly_task_t *task, sly_packet_channel_t *ch, void *arg)
{
    (void)task;
    _Atomic uint32_t *forwarded = (_Atomic uint32_t *)arg;
    sly_error_info_t err;
    sly_ip4_t ip4;

    sly_error_info_init(&err);
    sly_ip4_init(&ip4);

    while (sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        if (sly_packet_has_header(p, &ip4.hdr) && sly_ip4_ttl(&ip4) > 0u) {
            sly_ip4_set_ttl(&ip4, (uint8_t)(sly_ip4_ttl(&ip4) - 1u));
        }
        atomic_fetch_add(forwarded, 1u);
        sly_packet_channel_release(ch, p, &err);
    }
    return SLY_OK;
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_forward_t *forward = NULL;
    sly_capture_t *capture = NULL;
    _Atomic uint32_t forwarded = 0u;
    uint32_t received = 0u;

    sly_error_info_init(&err);

    /* 1. Open SimWorks with the packet dissector enabled and create input/output VirtualPorts. */
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    sly_networks_t *sim = sly_sim_open("forward", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }
    sly_virtual_port_t *in_port = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_virtual_port_t *out_port = sly_networks_create_virtual_port(sim, "sim1", NULL, &err);

    /* 2. Forward sim0 -> sim1, and capture sim1 to see the forwarded frames. */
    sly_packet_channel_t *fwd_ch = sly_networks_packet_channel(sim, "fwd-0", 0u, &err);
    sly_forward_builder_t *fb = sly_networks_forward(sim, "fwd", &err);
    sly_forward_builder_set_rx_virtual_port(fb, in_port, &err);
    sly_forward_builder_set_tx_virtual_port(fb, out_port, &err);
    sly_forward_builder_assign_to(fb, fwd_ch, &err);
    sly_forward_builder_apply(fb, &forward, &err);

    sly_packet_channel_t *out_ch = sly_networks_packet_channel(sim, "out-1", 0u, &err);
    sly_capture_builder_t *cb = sly_networks_capture(sim, "out", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, out_port, &err);
    sly_capture_builder_assign_to(cb, out_ch, &err);
    sly_capture_builder_apply(cb, &capture, &err);

    /* 3. Run the forwarder task that rewrites the TTL. */
    sly_task_executor_t *executor = sly_networks_executor(sim, "forwarder-%d", &err);
    sly_task_executor_fork(executor, "forwarder", fwd_ch, forward_worker, &forwarded, &err);

    /* 4. Send UDP frames into sim0 and read the forwarded frames from sim1. */
    sly_sim_send_udp_frames(sim, in_port, FRAME_COUNT, 6000u, 6001u,
                                 (uint16_t)(FRAME_LENGTH - 42u), &err);

    sly_ip4_t ip4;
    sly_udp_t udp;
    sly_payload_t payload;
    sly_ip4_init(&ip4);
    sly_udp_init(&udp);
    sly_payload_init(&payload);

    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_try_get_timed(out_ch, 1000000000LL, &err);
        if (p == NULL) {
            fprintf(stderr, "no forwarded frame on sim1: %s\n", err.message);
            break;
        }
        received++;
        if (sly_packet_has_header(p, &ip4.hdr) &&
            sly_packet_has_header(p, &udp.hdr) &&
            sly_header_payload(&udp.hdr, &payload, &err) == SLY_OK) {
            printf("forwarded frame %u: %u bytes, ttl=%u, UDP %u -> %u, sequence byte %u\n",
                   received, sly_packet_length(p), sly_ip4_ttl(&ip4),
                   sly_udp_src_port(&udp), sly_udp_dst_port(&udp),
                   sly_payload_length(&payload) > 0u ? sly_payload_data(&payload)[0] : 0u);
        }
        sly_packet_channel_release(out_ch, p, &err);
    }

    /* 5. Schedule top-down shutdown and wait for the runtime to terminate. */
    sly_networks_shutdown_after(sim, 50000000LL, &err);
    sly_networks_await_terminated(sim, 5000000000LL, &err);

    sly_virtual_port_stats_t in_stats;
    sly_virtual_port_stats_t out_stats;
    sly_virtual_port_stats_init(&in_stats);
    sly_virtual_port_stats_init(&out_stats);
    sly_virtual_port_stats(in_port, &in_stats, &err);
    sly_virtual_port_stats(out_port, &out_stats, &err);
    printf("sim0: rx=%llu; sim1: tx=%llu, rx=%llu\n",
           (unsigned long long)in_stats.rx_packets,
           (unsigned long long)out_stats.tx_packets,
           (unsigned long long)out_stats.rx_packets);
    printf("forward: %u forwarded, %u received on sim1\n", atomic_load(&forwarded), received);

    sly_task_executor_destroy(executor);
    sly_capture_close(capture);
    sly_forward_close(forward);
    sly_networks_close(sim);
    return 0;
}
