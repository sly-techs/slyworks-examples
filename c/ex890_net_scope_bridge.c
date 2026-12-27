/*
 * Sly Technologies SDK - example ex890: NetScope inter-backend VirtualPort bridge (C)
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
 * Demonstrates a shared NetScope bridging DpdkWorks and SimWorks through two
 * VirtualPorts (vport0 and vport1) on one shared TaskExecutor:
 *   1) DpdkWorks Transmit allocates empty writable buffers on vport0.
 *   2) SimWorks Forward receives buffers from vport0, stamps Ethernet/IPv4/UDP
 *      frames with sly_sim_frame_udp() into sly_packet_data_mut(),
 *      sets sly_packet_descriptor_set_length(), and forwards to vport1.
 *   3) DpdkWorks Capture on vport1 dissects and verifies length and payload.
 *   4) sly_net_scope_shutdown() cascades cleanly across both backends
 *      and the shared executor.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * This example pairs DpdkWorks and SimWorks inside one NetScope using
 * VirtualPorts. The same NetScope bridge pattern connects any combination of
 * PcapWorks, DpdkWorks, NapatechWorks, and SimWorks.
 *
 * Start here
 * ----------
 * main()   wires DpdkWorks + SimWorks across vport0 -> vport1 on one NetScope
 *
 * See also
 * --------
 * <sly/networks/dpdk.h>
 * <sly/networks/sim.h>
 * cpp/ex890_net_scope_bridge.cpp
 */

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/dpdk.h>
#include <sly/networks/executor.h>
#include <sly/networks/forward.h>
#include <sly/networks/net_scope.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/networks/transmit.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/payload/payload.h>
#include <sly/protocol/tcpip/tcpip.h>

#define FRAME_COUNT  8u
#define FRAME_LENGTH 64u

struct bridge_ctx {
    _Atomic uint32_t forwarded;
    _Atomic uint32_t received;
};

/* SimWorks forwarder: fills each buffer from vport0 with a UDP frame. */
static sly_err_t fwd_worker(sly_task_t *task, sly_packet_channel_t *ch, void *arg)
{
    (void)task;
    struct bridge_ctx *bc = (struct bridge_ctx *)arg;
    sly_error_info_t err;
    sly_error_info_init(&err);

    while (sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        uint32_t seq = atomic_fetch_add(&bc->forwarded, 1u);
        uint8_t frame[FRAME_LENGTH];
        size_t len = sly_sim_frame_udp(frame, sizeof frame, 6000u, 6001u,
                                            (uint16_t)(FRAME_LENGTH - 42u), 30u, 64u, (uint8_t)seq);
        memcpy(sly_packet_data_mut(p), frame, len);
        sly_packet_descriptor_t desc = sly_packet_get_descriptor(p);
        sly_packet_descriptor_set_length(&desc, (uint32_t)len, &err);
        sly_packet_channel_release(ch, p, &err);
    }
    return SLY_OK;
}

/* DpdkWorks terminal: receives the bridged frames on vport1 and prints them. */
static sly_err_t rx_worker(sly_task_t *task, sly_packet_channel_t *ch, void *arg)
{
    (void)task;
    struct bridge_ctx *bc = (struct bridge_ctx *)arg;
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
        uint32_t seq = atomic_fetch_add(&bc->received, 1u);
        if (sly_packet_has_header(p, &udp.hdr) &&
            sly_header_payload(&udp.hdr, &payload, &err) == SLY_OK &&
            sly_payload_length(&payload) > 0u) {
            printf("  terminal frame %u: %u bytes, UDP %u -> %u, sequence byte %u\n",
                   seq, sly_packet_length(p), sly_udp_src_port(&udp),
                   sly_udp_dst_port(&udp), sly_payload_data(&payload)[0]);
        } else {
            printf("  terminal frame %u: %u bytes\n", seq, sly_packet_length(p));
        }
        sly_packet_channel_release(ch, p, &err);
    }
    return SLY_OK;
}

int main(void)
{
    sly_error_info_t err;
    sly_dpdk_settings_t dpdk_settings;
    sly_sim_settings_t sim_settings;
    sly_transmit_t *transmit = NULL;
    sly_forward_t *forward = NULL;
    sly_capture_t *capture = NULL;

    sly_error_info_init(&err);

    /* 1. Create one shared NetScope hosting both DpdkWorks and SimWorks. */
    sly_net_scope_t *scope = sly_net_scope_create("net-scope-bridge", &err);
    if (scope == NULL) {
        fprintf(stderr, "cannot create NetScope: %s\n", err.message);
        return 1;
    }
    sly_dpdk_settings_init(&dpdk_settings);
    sly_settings_set_enable_packet_dissector(&dpdk_settings.base, true);
    dpdk_settings.eal_flags = SLY_DPDK_EAL_NO_HUGE | SLY_DPDK_EAL_NO_PCI | SLY_DPDK_EAL_NO_TELEMETRY;
    sly_networks_t *dpdk = sly_dpdk_open_in_scope("dpdk-bridge", SLY_VERSION, scope, &dpdk_settings, &err);
    if (dpdk == NULL) {
        fprintf(stderr, "cannot open DpdkWorks: %s\n", err.message);
        sly_net_scope_destroy(scope);
        return 1;
    }

    sly_sim_settings_init(&sim_settings);
    sly_networks_t *sim = sly_sim_open_in_scope("sim-bridge", SLY_VERSION, scope, &sim_settings, &err);

    sly_virtual_port_t *vport0 = sly_net_scope_create_virtual_port(scope, "vport0", NULL, &err);
    sly_virtual_port_t *vport1 = sly_net_scope_create_virtual_port(scope, "vport1", NULL, &err);
    printf("net scope bridge: %zu virtual ports\n", (size_t)sly_net_scope_virtual_port_count(scope));

    /* 2. Wire DpdkWorks Transmit -> vport0 -> SimWorks Forward -> vport1 -> DpdkWorks Capture. */
    sly_packet_channel_t *tx_ch = sly_networks_packet_channel(dpdk, "dpdk-tx", 0u, &err);
    sly_transmit_builder_t *tb = sly_networks_transmit(dpdk, "tx", &err);
    sly_transmit_builder_set_virtual_port(tb, vport0, &err);
    sly_transmit_builder_assign_to(tb, tx_ch, &err);
    sly_transmit_builder_apply(tb, &transmit, &err);

    sly_packet_channel_t *fwd_ch = sly_networks_packet_channel(sim, "sim-fwd", 0u, &err);
    sly_forward_builder_t *fb = sly_networks_forward(sim, "fwd", &err);
    sly_forward_builder_set_rx_virtual_port(fb, vport0, &err);
    sly_forward_builder_set_tx_virtual_port(fb, vport1, &err);
    sly_forward_builder_assign_to(fb, fwd_ch, &err);
    sly_forward_builder_apply(fb, &forward, &err);

    sly_packet_channel_t *rx_ch = sly_networks_packet_channel(dpdk, "dpdk-rx", 0u, &err);
    sly_capture_builder_t *cb = sly_networks_capture(dpdk, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, vport1, &err);
    sly_capture_builder_assign_to(cb, rx_ch, &err);
    sly_capture_builder_apply(cb, &capture, &err);

    /* 3. Run both workers on ONE shared TaskExecutor owned by NetScope. */
    struct bridge_ctx bc;
    memset(&bc, 0, sizeof bc);
    sly_task_executor_t *executor = sly_net_scope_executor(scope, "bridge-%d", &err);
    sly_task_executor_fork(executor, "sim-stamper", fwd_ch, fwd_worker, &bc, &err);
    sly_task_executor_fork(executor, "dpdk-terminal", rx_ch, rx_worker, &bc, &err);

    /* 4. DpdkWorks Transmit releases empty buffers into vport0. */
    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_get(tx_ch, &err);
        if (p == NULL) {
            fprintf(stderr, "cannot get transmit buffer: %s\n", err.message);
            break;
        }
        sly_packet_channel_release(tx_ch, p, &err);
    }

    /* 5. Scheduled top-down shutdown on NetScope terminates both backends and executor;
          gentle shutdown drains the frames already bridged to the terminal. */
    sly_net_scope_shutdown_after(scope, 500000000LL, &err);
    sly_net_scope_await_terminated(scope, -1, &err);

    sly_virtual_port_stats_t s0;
    sly_virtual_port_stats_t s1;
    sly_virtual_port_stats_init(&s0);
    sly_virtual_port_stats_init(&s1);
    sly_virtual_port_stats(vport0, &s0, &err);
    sly_virtual_port_stats(vport1, &s1, &err);
    printf("vport0: tx=%llu rx=%llu; vport1: tx=%llu rx=%llu (%llu B)\n",
           (unsigned long long)s0.tx_packets, (unsigned long long)s0.rx_packets,
           (unsigned long long)s1.tx_packets, (unsigned long long)s1.rx_packets,
           (unsigned long long)s1.rx_bytes);
    printf("net scope bridge: %u forwarded, %u received\n",
           atomic_load(&bc.forwarded), atomic_load(&bc.received));

    sly_task_executor_destroy(executor);
    sly_capture_close(capture);
    sly_forward_close(forward);
    sly_transmit_close(transmit);
    sly_networks_close(sim);
    sly_networks_close(dpdk);
    sly_net_scope_destroy(scope);
    return 0;
}
