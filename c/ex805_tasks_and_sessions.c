/*
 * Sly Technologies SDK - example ex805: tasks, sessions, and token channels (C)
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
 * Demonstrates TaskExecutor, TaskGroup, PacketChannel, and TokenChannel
 * coordination under a single top-down scheduled shutdown. Frames sent into a
 * VirtualPort are read by a packet worker that emits tokens with
 * sly_token_channel_try_emit(), consumed by a token worker in a TaskGroup.
 * The live ServiceSession tree is rendered before shutdown_after() terminates
 * the hierarchy.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sly_sim_send() delivery. The same task, session, and token
 * channel code runs unchanged on PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   starts packet and token workers, prints session tree, shuts down
 *
 * See also
 * --------
 * <sly/networks/sim.h>
 * <sly/networks/token_channel.h>
 * cpp/ex805_tasks_and_sessions.cpp
 */

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/session.h>
#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/executor.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/networks/token_channel.h>

#define TOKEN_KIND_PACKET 1u
#define FRAME_COUNT       16u

struct work_ctx {
    sly_token_channel_t *tokens;
    _Atomic uint32_t packets_seen;
    _Atomic uint32_t tokens_seen;
};

/* Counts packets and emits one token per packet. */
static sly_err_t packet_worker(sly_task_t *task, sly_packet_channel_t *ch, void *arg)
{
    (void)task;
    struct work_ctx *wc = (struct work_ctx *)arg;
    sly_error_info_t err;
    sly_error_info_init(&err);

    while (sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        atomic_fetch_add(&wc->packets_seen, 1u);

        sly_token_t token;
        memset(&token, 0, sizeof token);
        token.kind = TOKEN_KIND_PACKET;
        token.length = 4u;
        token.data[0] = (uint8_t)(sly_packet_length(p) & 0xffu);
        sly_token_channel_try_emit(wc->tokens, &token, &err);

        sly_packet_channel_release(ch, p, &err);
    }
    return SLY_OK;
}

/* Counts the packet tokens emitted by the packet worker. */
static sly_err_t token_worker(sly_task_t *task, sly_token_channel_t *tc, void *arg)
{
    (void)task;
    struct work_ctx *wc = (struct work_ctx *)arg;
    sly_error_info_t err;
    sly_error_info_init(&err);

    while (sly_token_channel_is_active(tc)) {
        sly_token_t token;
        if (sly_token_channel_get(tc, &token, &err) != SLY_OK) {
            break;
        }
        if (token.kind == TOKEN_KIND_PACKET) {
            atomic_fetch_add(&wc->tokens_seen, 1u);
        }
    }
    return SLY_OK;
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_token_channel_settings_t tc_settings;
    sly_capture_t *capture = NULL;

    sly_error_info_init(&err);

    /* 1. Open SimWorks and create a VirtualPort. */
    sly_sim_settings_init(&settings);
    sly_networks_t *sim = sly_sim_open("tasks-and-sessions", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);

    /* 2. Capture sim0 into a PacketChannel and a TokenChannel. */
    sly_packet_channel_t *channel = sly_networks_packet_channel(sim, "rx-0", 0u, &err);
    sly_token_channel_settings_init(&tc_settings);
    tc_settings.capacity = 64u;
    sly_token_channel_t *tokens = sly_networks_token_channel(sim, "packet-events", &tc_settings, &err);

    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_assign_to(cb, channel, &err);
    sly_capture_builder_assign_to_token_channel(cb, tokens, &err);
    sly_capture_builder_apply(cb, &capture, &err);

    /* 3. Start the packet reader on a TaskExecutor and the token reader in a TaskGroup. */
    struct work_ctx wc;
    memset(&wc, 0, sizeof wc);
    wc.tokens = tokens;

    sly_task_executor_t *executor = sly_networks_executor(sim, "worker-%d", &err);
    sly_task_group_t *group = sly_task_executor_create_group(executor, "token-readers", &err);
    sly_task_executor_fork(executor, "packet-reader", channel, packet_worker, &wc, &err);
    sly_task_group_fork_token(group, "token-reader", tokens, token_worker, &wc, &err);

    /* 4. Feed frames into sim0 and print the live session hierarchy. */
    sly_sim_send_udp_frames(sim, sim0, FRAME_COUNT, 6000u, 6001u, 22u, &err);

    char tree[2048];
    sly_session_render_tree(sly_networks_session(sim), tree, sizeof tree);
    printf("live session hierarchy:\n%s", tree);

    /* 5. Gentle shutdown drains the packets and tokens already delivered to the workers. */
    sly_networks_shutdown_after(sim, 500000000LL, &err);
    sly_networks_await_terminated(sim, -1, &err);

    printf("\ntasks and sessions: %u packets, %u tokens\n",
           atomic_load(&wc.packets_seen), atomic_load(&wc.tokens_seen));

    sly_task_executor_destroy(executor);
    sly_capture_close(capture);
    sly_networks_close(sim);
    return 0;
}
