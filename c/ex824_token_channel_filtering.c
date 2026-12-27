/*
 * Sly Technologies SDK - C example ex824: TokenChannel protocol token filtering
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
 * Shows how protocol tokens released by a Capture are selected at three
 * levels, with the priority operation > channel > endpoint:
 *
 * 1. TokenChannelSettings::enable_tokens() selects tokens when the channel
 *    is created with sly_networks_token_channel().
 * 2. Each forked token task receives an endpoint handle. The endpoint can
 *    select its own tokens with sly_token_channel_enable_tokens() and
 *    sly_token_channel_disable_tokens().
 * 3. The Capture builder selects tokens for the operation with
 *    sly_capture_builder_enable_tokens() and
 *    sly_capture_builder_disable_tokens(). An explicit disable at the
 *    operation level wins over enables at the channel and endpoint levels.
 *
 * A protocol token carries the protocol identifier in kind and has
 * SLY_TOKEN_F_PROTOCOL set. On delivery, every endpoint checks the
 * token against its own effective mask and either queues it or skips it.
 * Token bits are the compact per-pack bits of sly_protocol_token_bit(),
 * so every protocol of a pack, including protocols with an index of 64 or
 * more such as TCP and UDP, can be selected with
 * sly_protocol_token_mask() or the enable_protocol() helpers.
 *
 * Backend use cases
 * -----------------
 * The example uses SimWorks in standalone simulation mode with synthetic
 * frames. The same Capture and TokenChannel pipeline runs unchanged on
 * PcapWorks, DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()  create a TokenChannel, fork three endpoint readers with different
 *         selections, capture frames, and print the tokens each endpoint got
 *
 * See also
 * --------
 * <sly/networks/token_channel.h>
 * <sly/networks/capture.h>
 * cpp/ex824_token_channel_filtering.cpp
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/executor.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/networks/token_channel.h>
#include <sly/protocol/core/protocol_ids.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/tcpip/dissector.h>

#define BIT(proto) sly_protocol_token_mask(proto)
#define FRAME_COUNT 3u

typedef struct endpoint_stats {
    const char *name;
    _Atomic(sly_token_channel_t *) endpoint;
    pthread_mutex_t mutex;
    uint32_t ethernet;
    uint32_t vlan;
    uint32_t ipv4;
    uint32_t ipv6;
    uint32_t tcp;
    uint32_t udp;
    uint32_t other;
} endpoint_stats_t;

/* Reads protocol tokens from one endpoint until the channel shuts down. */
static sly_err_t endpoint_reader(sly_task_t *task, sly_token_channel_t *tc, void *arg)
{
    endpoint_stats_t *st = (endpoint_stats_t *)arg;
    sly_error_info_t err;
    sly_error_info_init(&err);
    atomic_store(&st->endpoint, tc);

    /* Endpoint level selection. */
    if (strcmp(st->name, "vlan-monitor") == 0) {
        /* Wants VLAN tokens in addition to the channel selection. */
        sly_token_channel_enable_protocol(tc, SLY_PROTO_VLAN, true, &err);
    } else if (strcmp(st->name, "ipv6-monitor") == 0) {
        /* Does not want IPv4 tokens: enable_tokens(..., false) equals disable_tokens(). */
        sly_token_channel_enable_protocol(tc, SLY_PROTO_IPV4, false, &err);
        sly_token_channel_enable_protocol(tc, SLY_PROTO_IPV6, true, &err);
        /* Does not want UDP tokens either; UDP has protocol index 0x41. */
        sly_token_channel_disable_protocol(tc, SLY_PROTO_UDP, &err);
    }

    while (sly_task_is_active(task) && sly_token_channel_is_active(tc)) {
        sly_token_t tok;
        /*
         * Block in get() until a token arrives. The read fails once the
         * channel shuts down with the runtime, which ends the loop.
         */
        if (sly_token_channel_get(tc, &tok, &err) != SLY_OK) {
            break;
        }
        if ((tok.flags & SLY_TOKEN_F_PROTOCOL) == 0u) {
            continue;
        }
        pthread_mutex_lock(&st->mutex);
        if (tok.kind == SLY_PROTO_ETHERNET) {
            st->ethernet++;
        } else if (tok.kind == SLY_PROTO_VLAN) {
            st->vlan++;
        } else if (tok.kind == SLY_PROTO_IPV4) {
            st->ipv4++;
        } else if (tok.kind == SLY_PROTO_IPV6) {
            st->ipv6++;
        } else if (tok.kind == SLY_PROTO_TCP) {
            st->tcp++;
        } else if (tok.kind == SLY_PROTO_UDP) {
            st->udp++;
        } else {
            st->other++;
        }
        pthread_mutex_unlock(&st->mutex);
    }
    return SLY_OK;
}

static void print_stats(endpoint_stats_t *st)
{
    pthread_mutex_lock(&st->mutex);
    printf("  endpoint %u %-13s ethernet=%u vlan=%u ipv4=%u ipv6=%u tcp=%u udp=%u other=%u filtered=%llu\n",
           sly_token_channel_endpoint_index(atomic_load(&st->endpoint)), st->name, st->ethernet, st->vlan,
           st->ipv4, st->ipv6, st->tcp, st->udp, st->other,
           (unsigned long long)sly_token_channel_filtered(atomic_load(&st->endpoint)));
    pthread_mutex_unlock(&st->mutex);
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_error_info_init(&err);
    sly_protocol_tcpip_register_stack_layers();
    printf("token channel filtering:\n");

    /* 1. Open SimWorks with the packet dissector enabled. */
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    sly_networks_t *sim = sly_sim_open("token-filtering", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }

    /* 2. Channel level: Ethernet, IPv4, and IPv6 tokens, plus TCP and UDP (protocol indexes 0x40 and 0x41). */
    sly_token_channel_settings_t ts;
    sly_token_channel_settings_init(&ts);
    sly_token_channel_settings_enable_tokens(
        &ts, SLY_PACK_TCPIP,
        BIT(SLY_PROTO_ETHERNET) | BIT(SLY_PROTO_IPV4) | BIT(SLY_PROTO_IPV6), true);
    sly_token_channel_settings_enable_tokens(
        &ts, SLY_PACK_TCPIP, BIT(SLY_PROTO_TCP) | BIT(SLY_PROTO_UDP), true);
    sly_token_channel_t *tokens = sly_networks_token_channel(sim, "tokens", &ts, &err);
    /* Start the token channel now, so readers can block in get() before the capture is applied. */
    sly_token_channel_start(tokens, &err);

    /* 3. Fork three endpoint readers with different endpoint selections. */
    endpoint_stats_t eps[3];
    static const char *const names[3] = { "default", "vlan-monitor", "ipv6-monitor" };
    sly_task_executor_t *exec = sly_networks_executor(sim, "readers", &err);
    for (int i = 0; i < 3; i++) {
        memset(&eps[i], 0, sizeof eps[i]);
        eps[i].name = names[i];
        pthread_mutex_init(&eps[i].mutex, NULL);
        sly_task_executor_fork_token(exec, names[i], tokens, endpoint_reader, &eps[i], &err);
    }
    /* Give the readers time to bind their endpoints and set endpoint selections. */
    for (int i = 0; i < 200 && (atomic_load(&eps[0].endpoint) == NULL || atomic_load(&eps[1].endpoint) == NULL ||
                                atomic_load(&eps[2].endpoint) == NULL); i++) {
        struct timespec ts_wait = { 0, 1000000L };
        nanosleep(&ts_wait, NULL);
    }

    /* 4. Capture sim0 into a PacketChannel and the TokenChannel. */
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
    sly_packet_channel_t *ch = sly_networks_packet_channel(sim, "rx-0", NULL, &err);

    sly_protocol_stack_t stack;
    sly_protocol_stack_init(&stack);
    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_builder_assign_to_token_channel(cb, tokens, &err);
    sly_capture_builder_using_stack(cb, &stack, &err);
    /* Operation level: VLAN is suppressed everywhere, even where an endpoint enabled it. */
    sly_capture_builder_disable_protocol(cb, SLY_PROTO_VLAN, &err);
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    uint64_t production = 0u;
    sly_token_channel_effective_tokens(tokens, SLY_PACK_TCPIP, &production, &err);
    printf("production mask (tcpip pack): 0x%llx\n", (unsigned long long)production);

    /* 5. Send three frames and drain the PacketChannel. */
    uint8_t frame[128];
    size_t len;
    /* Frame 0: Ethernet + VLAN (VID 100) + IPv4 + UDP. */
    len = sly_sim_frame_vlan_udp(frame, sizeof frame, 100u, NULL, NULL, 5000u, 5353u, NULL, 6u);
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);
    /* Frame 1: Ethernet + IPv4 + TCP (dst 80). */
    len = sly_sim_frame_tcp(frame, sizeof frame, 1234u, 80u, 8u, 2u, 64u, 'H');
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);
    /* Frame 2: Ethernet + IPv6 + TCP. */
    len = sly_sim_frame_tcp6(frame, sizeof frame, NULL, NULL, 4096u, 443u, 0x18u, 2u, NULL, 4u);
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);
    for (uint32_t i = 0; i < FRAME_COUNT; i++) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p != NULL) {
            sly_packet_channel_release(ch, p, &err);
        }
    }

    /* Let the readers drain their endpoints before shutdown. */
    struct timespec settle = { 0, 300000000L };
    nanosleep(&settle, NULL);

    sly_networks_shutdown(sim);
    sly_networks_await_terminated(sim, 5000000000LL, &err);

    /* 6. Print the tokens each endpoint received. */
    for (int i = 0; i < 3; i++) {
        if (atomic_load(&eps[i].endpoint) != NULL) {
            print_stats(&eps[i]);
        }
    }

    sly_task_executor_destroy(exec);
    sly_capture_close(cap);
    sly_networks_close(sim);
    return 0;
}
