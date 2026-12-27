/*
 * Sly Technologies SDK - example ex846: offline pcap, tokens and protocol artifacts in one pass (C)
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
 * Writes four frames (two TCP, two UDP) to a temporary .pcap file and reads
 * it offline in a single ProtocolStack pass that feeds three channels at
 * once: a PacketChannel for raw packets, a ProtocolChannel delivering protocol
 * artifacts emitted by a processor, and a TokenChannel with protocol tokens.
 * The token selection uses enable_tokens with its enabled
 * flag, and the session sizes its receive buffers for jumbo frames and TSO
 * super-frames. The temporary file is removed at the end.
 *
 * Start here
 * ----------
 * main()   runs one offline ProtocolStack pass into PacketChannel, ProtocolChannel, and TokenChannel
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/protocol/core/stack/processor.h>
 * cpp/ex846_pcap_offline_tokens_and_artifacts.cpp
 */

#define _POSIX_C_SOURCE 200809L

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/networks/protocol_channel.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/protocol_artifact.h>
#include <sly/protocol/core/protocol_ids.h>
#include <sly/protocol/core/stack/processor.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/tcpip/dissector.h>
#include <sly/protocol/tcpip/tcpip.h>

#define FRAME_COUNT 4u
#define KIND_FRAME_INFO 0x1001u
#define TS_BASE 1700000000000000000ULL
#define BIT(proto) sly_protocol_token_mask((uint32_t)(proto))

static void sleep_ms(long ms)
{
    struct timespec w = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&w, NULL);
}

/* One artifact per packet: its sequence number and captured length. */
struct frame_info {
    sly_protocol_artifact_t base;
    uint32_t sequence;
    uint32_t length;
};

struct frame_info_processor {
    sly_processor_t processor;
    uint64_t calls;
    uint32_t tcp;
    uint32_t udp;
    struct frame_info infos[FRAME_COUNT];
};

static void on_protocol(sly_processor_t *proc, sly_protocol_artifact_t *artifact,
                        sly_processor_ctx_t *pctx, sly_layer_ctx_t *lctx)
{
    (void)artifact;
    struct frame_info_processor *self = (struct frame_info_processor *)proc->self;
    uint64_t idx = self->calls++;
    struct frame_info *fi = &self->infos[idx % FRAME_COUNT];
    sly_packet_t *pkt = lctx != NULL ? lctx->packet : NULL;
    sly_protocol_artifact_init(&fi->base, KIND_FRAME_INFO);
    fi->sequence = (uint32_t)(idx + 1u);
    fi->length = pkt != NULL ? sly_packet_length(pkt) : 0u;
    if (pkt != NULL) {
        sly_tcp_t tcp;
        sly_udp_t udp;
        sly_tcp_init(&tcp);
        sly_udp_init(&udp);
        self->tcp += sly_packet_has_header(pkt, &tcp.hdr) ? 1u : 0u;
        self->udp += sly_packet_has_header(pkt, &udp.hdr) ? 1u : 0u;
    }
    printf("  packet #%llu %u B\n", (unsigned long long)(idx + 1u), fi->length);
    if (pctx != NULL && pctx->emit_artifact != NULL) {
        pctx->emit_artifact(pctx->sink, &fi->base);
    }
}

static const sly_processor_ops_t frame_info_ops = {
    NULL, on_protocol, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL,
};

typedef struct token_counts {
    _Atomic uint32_t ethernet;
    _Atomic uint32_t ipv4;
    _Atomic uint32_t tcp;
    _Atomic uint32_t udp;
    _Atomic int      ready;
} token_counts_t;

static sly_err_t token_reader(sly_task_t *task, sly_token_channel_t *ep, void *user)
{
    token_counts_t *tc = (token_counts_t *)user;
    atomic_store(&tc->ready, 1);
    while (sly_task_is_active(task) && sly_token_channel_is_active(ep)) {
        sly_token_t tok;
        sly_error_info_t err;
        sly_error_info_init(&err);
        /*
         * Block in get() until a token arrives. The read fails once the
         * channel shuts down with the runtime, which ends the loop.
         */
        if (sly_token_channel_get(ep, &tok, &err) != SLY_OK) {
            break;
        }
        if ((tok.flags & SLY_TOKEN_F_PROTOCOL) == 0u) {
            continue;
        }
        if (tok.kind == SLY_PROTO_ETHERNET) {
            atomic_fetch_add(&tc->ethernet, 1u);
        } else if (tok.kind == SLY_PROTO_IPV4) {
            atomic_fetch_add(&tc->ipv4, 1u);
        } else if (tok.kind == SLY_PROTO_TCP) {
            atomic_fetch_add(&tc->tcp, 1u);
        } else if (tok.kind == SLY_PROTO_UDP) {
            atomic_fetch_add(&tc->udp, 1u);
        }
    }
    return SLY_OK;
}

int main(void)
{
    sly_error_info_t err;
    char path[256];
    uint8_t buf[512];
    sly_error_info_init(&err);
    snprintf(path, sizeof path, "/tmp/sly_c_ex846_%ld.pcap", (long)getpid());
    sly_protocol_tcpip_register_stack_layers();

    /* 1. Write two TCP and two UDP frames to a temporary .pcap file. */
    sly_pcap_dump_t *dump = sly_pcap_dump_open(
        path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DUMP_DEFAULT_SNAPLEN, &err);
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
    sly_pcap_dump_close(dump);

    /* 2. Receive buffers sized for jumbo frames, then for TSO super-frames. */
    sly_pcap_settings_t settings;
    sly_pcap_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    settings.snaplen = SLY_PCAP_JUMBO_SNAPLEN;
    settings.snaplen = SLY_PCAP_TSO_DEFAULT_SNAPLEN;
    settings.packet_size = SLY_PCAP_JUMBO_SNAPLEN;
    printf("rx buffers: snaplen %u, packet_size %u\n", settings.snaplen, settings.packet_size);

    sly_networks_t *pcap = sly_pcap_open("pcap-tokens-artifacts", SLY_VERSION, &settings, &err);
    if (pcap == NULL) {
        unlink(path);
        return 1;
    }
    uint32_t port = sly_pcap_open_offline(pcap, path, &err);

    /* 3. TokenChannel: Ethernet and IPv4 on, TCP on, UDP explicitly off. */
    sly_token_channel_settings_t ts;
    sly_token_channel_settings_init(&ts);
    sly_token_channel_settings_enable_tokens(
        &ts, SLY_PACK_TCPIP, BIT(SLY_PROTO_ETHERNET) | BIT(SLY_PROTO_IPV4), true);
    sly_token_channel_settings_enable_tokens(&ts, SLY_PACK_TCPIP, BIT(SLY_PROTO_TCP), true);
    sly_token_channel_settings_disable_tokens(&ts, SLY_PACK_TCPIP, BIT(SLY_PROTO_UDP));
    sly_token_channel_t *tokens = sly_networks_token_channel(pcap, "tokens", &ts, &err);
    /* Start the token channel now, so readers can block in get() before the capture is applied. */
    sly_token_channel_start(tokens, &err);

    token_counts_t counts = {0};
    sly_task_executor_t *exec = sly_networks_executor(pcap, "token-exec", &err);
    sly_task_executor_fork_token(exec, "token-reader", tokens, token_reader, &counts, &err);
    for (int i = 0; i < 200 && !atomic_load(&counts.ready); i++) {
        sleep_ms(1);
    }

    /* 4. One capture, one ProtocolStack pass, three channels. */
    struct frame_info_processor fp;
    memset(&fp, 0, sizeof fp);
    sly_processor_init(&fp.processor, &frame_info_ops, &fp);

    sly_protocol_channel_settings_t pc_settings;
    sly_protocol_channel_settings_init(&pc_settings);
    pc_settings.processor = &fp.processor;

    sly_packet_channel_t *packets = sly_networks_packet_channel(pcap, "rx-offline", NULL, &err);

    sly_protocol_channel_t *artifacts =
        sly_networks_protocol_channel(pcap, "artifacts", &pc_settings, &err);

    sly_protocol_stack_t stack;
    sly_protocol_stack_init(&stack);
    sly_capture_builder_t *cb = sly_networks_capture_port(pcap, "cap-offline", port, &err);
    sly_capture_builder_assign_to(cb, packets, &err);
    sly_capture_builder_assign_to_protocol_channel(cb, artifacts, &err);
    sly_capture_builder_assign_to_token_channel(cb, tokens, &err);
    sly_capture_builder_using_stack(cb, &stack, &err);
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    uint32_t n_artifacts = 0u;
    /* Block in get() until an artifact arrives; the end of the file ends the channel. */
    while (n_artifacts < FRAME_COUNT && sly_protocol_channel_is_active(artifacts)) {
        sly_error_info_init(&err);
        sly_protocol_artifact_t *a = sly_protocol_channel_get(artifacts, &err);
        if (a == NULL) {
            break;
        }
        const struct frame_info *fi = (const struct frame_info *)a;
        n_artifacts++;
        printf("  artifact #%u sequence %u length %u\n", n_artifacts, fi->sequence, fi->length);
        (void)sly_protocol_channel_release(artifacts, a, &err);
    }

    uint32_t n_packets = 0u;
    while (n_packets < FRAME_COUNT && sly_packet_channel_is_active(packets)) {
        sly_error_info_init(&err);
        sly_packet_t *pkt = sly_packet_channel_get(packets, &err);
        if (pkt == NULL) {
            break;
        }
        n_packets++;
        (void)sly_packet_channel_release(packets, pkt, &err);
    }

    sleep_ms(200);
    sly_networks_shutdown(pcap);
    sly_networks_await_terminated(pcap, 5000000000LL, &err);
    sly_task_executor_destroy(exec);
    sly_capture_close(cap);
    sly_networks_close(pcap);
    unlink(path);

    uint32_t tok_eth = atomic_load(&counts.ethernet);
    uint32_t tok_ip4 = atomic_load(&counts.ipv4);
    uint32_t tok_tcp = atomic_load(&counts.tcp);
    uint32_t tok_udp = atomic_load(&counts.udp);

    printf("pcap offline tokens and artifacts: packets %u (tcp=%u udp=%u), artifacts %u, "
           "tokens (eth=%u ipv4=%u tcp=%u udp=%u)\n",
           (uint32_t)fp.calls, fp.tcp, fp.udp, n_artifacts, tok_eth, tok_ip4, tok_tcp, tok_udp);
    return 0;
}
