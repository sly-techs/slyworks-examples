/*
 * Sly Technologies SDK - example ex806: custom Processor and ProtocolChannel (C)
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
 * Runs a custom sly_processor_t in two modes on a VirtualPort:
 *   1) sly_capture_set_processor() installs it on a running capture. It
 *      replaces the internal protocol stack of the capture, and its
 *      process_packet callback runs on each packet before the PacketChannel
 *      delivers it. Returning NULL would drop the packet.
 *   2) The processor field of sly_protocol_channel_settings_t gives it to a
 *      ProtocolChannel. Its process_protocol callback runs once per packet
 *      when the ProtocolChannel is read and emits custom ProtocolArtifact
 *      summaries.
 *
 * sly_capture_set_processor(), sly_capture_set_stack() and
 * sly_capture_set_dissector() are full replacements of the single processing
 * slot of the capture channels, and a custom processor cannot be combined
 * with selectors, token settings, token channels or passive protocol
 * channels. Such combinations fail with SLY_ERR_CONFIG.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sly_sim_send() delivery. The same Processor and
 * ProtocolChannel code runs unchanged on PcapWorks, DpdkWorks, and
 * NapatechWorks.
 *
 * Start here
 * ----------
 * main()   runs both the PacketChannel and ProtocolChannel processor paths
 *
 * See also
 * --------
 * <sly/networks/sim.h>
 * <sly/networks/protocol_channel.h>
 * cpp/ex806_protocol_channel.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/protocol_channel.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>

#define FRAME_COUNT  4u
#define KIND_SUMMARY 0x1001u

/* A custom protocol artifact: the sequence number and length of one packet. */
struct packet_summary {
    sly_protocol_artifact_t base;
    uint32_t sequence;
    uint32_t length;
};

struct summary_processor {
    sly_processor_t processor;
    uint64_t packet_calls;
    uint64_t protocol_calls;
    struct packet_summary summaries[FRAME_COUNT];
};

/* Packet path: counts the packets and passes each one on unchanged. */
static sly_packet_t *on_packet(sly_processor_t *proc, sly_packet_t *pkt,
                                    sly_processor_ctx_t *pctx, sly_layer_ctx_t *lctx)
{
    (void)pctx;
    (void)lctx;
    ((struct summary_processor *)proc->self)->packet_calls++;
    return pkt;
}

/* Protocol path: builds a PacketSummary for each packet and emits it. */
static void on_protocol(sly_processor_t *proc, sly_protocol_artifact_t *artifact,
                        sly_processor_ctx_t *pctx, sly_layer_ctx_t *lctx)
{
    (void)artifact;
    struct summary_processor *self = (struct summary_processor *)proc->self;
    uint64_t idx = self->protocol_calls++;
    struct packet_summary *s = &self->summaries[idx % FRAME_COUNT];
    sly_packet_t *pkt = lctx != NULL ? lctx->packet : NULL;

    sly_protocol_artifact_init(&s->base, KIND_SUMMARY);
    s->sequence = (uint32_t)(idx + 1u);
    s->length = pkt != NULL ? sly_packet_length(pkt) : 0u;
    if (pctx != NULL && pctx->emit_artifact != NULL) {
        pctx->emit_artifact(pctx->sink, &s->base);
    }
}

static const sly_processor_ops_t summary_proc_ops = {
    on_packet, on_protocol, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL,
};

static void init_processor(struct summary_processor *sp)
{
    memset(sp, 0, sizeof *sp);
    sly_processor_init(&sp->processor, &summary_proc_ops, sp);
}

static void send_frames(sly_networks_t *sim, sly_virtual_port_t *vp)
{
    sly_error_info_t err;
    sly_error_info_init(&err);
    for (uint32_t i = 0u; i < FRAME_COUNT; i++) {
        uint8_t frame[128];
        size_t len = sly_sim_frame_udp(frame, sizeof frame, 6000u, 6001u,
                                            (uint16_t)(18u + i * 8u), 30u, 64u, (uint8_t)i);
        sly_sim_send(sim, vp, frame, (uint32_t)len, &err);
    }
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_error_info_init(&err);
    sly_sim_settings_init(&settings);

    /* 1. PacketChannel path: process_packet runs on each packet before get(). */
    {
        sly_networks_t *sim = sly_sim_open("protocol-packet-path", SLY_VERSION, &settings, &err);
        if (sim == NULL) {
            fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
            return 1;
        }
        sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
        struct summary_processor sp;
        init_processor(&sp);

        sly_packet_channel_t *ch = sly_networks_packet_channel(sim, "rx-0", 0u, &err);
        sly_capture_builder_t *cb = sly_networks_capture(sim, "packets", NULL, &err);
        sly_capture_t *cap = NULL;
        sly_capture_builder_set_virtual_port(cb, sim0, &err);
        sly_capture_builder_assign_to(cb, ch, &err);
        sly_capture_builder_apply(cb, &cap, &err);
        sly_capture_set_processor(cap, &sp.processor, NULL, NULL, &err);

        send_frames(sim, sim0);

        printf("packet channel (process_packet path):\n");
        uint32_t packets = 0u;
        while (packets < FRAME_COUNT && sly_packet_channel_is_active(ch)) {
            sly_packet_t *p = sly_packet_channel_get(ch, &err);
            if (p == NULL) {
                break;
            }
            packets++;
            printf("  packet %u: %u bytes\n", packets, sly_packet_length(p));
            sly_packet_channel_release(ch, p, &err);
        }
        sly_networks_shutdown(sim);
        sly_networks_await_terminated(sim, 5000000000LL, &err);
        printf("  packets %u, process_packet calls %llu, process_protocol calls %llu\n",
               packets, (unsigned long long)sp.packet_calls, (unsigned long long)sp.protocol_calls);

        sly_capture_close(cap);
        sly_networks_close(sim);
    }

    /* 2. ProtocolChannel path: process_protocol emits custom ProtocolArtifacts. */
    {
        sly_networks_t *sim = sly_sim_open("protocol-artifact-path", SLY_VERSION, &settings, &err);
        if (sim == NULL) {
            fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
            return 1;
        }
        sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);
        struct summary_processor sp;
        init_processor(&sp);

        sly_protocol_channel_settings_t pc_settings;
        sly_protocol_channel_settings_init(&pc_settings);
        pc_settings.processor = &sp.processor;
        sly_protocol_channel_t *pc = sly_networks_protocol_channel(sim, "summaries", &pc_settings, &err);
        sly_capture_builder_t *cb = sly_networks_capture(sim, "protocols", NULL, &err);
        sly_capture_t *cap = NULL;
        sly_capture_builder_set_virtual_port(cb, sim0, &err);
        sly_capture_builder_assign_to_protocol_channel(cb, pc, &err);
        sly_capture_builder_apply(cb, &cap, &err);

        send_frames(sim, sim0);

        printf("protocol channel (process_protocol path):\n");
        uint32_t artifacts = 0u;
        while (artifacts < FRAME_COUNT && sly_protocol_channel_is_active(pc)) {
            sly_protocol_artifact_t *obj = sly_protocol_channel_get(pc, &err);
            if (obj == NULL) {
                break;
            }
            artifacts++;
            const struct packet_summary *summary = (const struct packet_summary *)obj;
            printf("  artifact %u: kind 0x%x, sequence %u, length %u\n", artifacts,
                   sly_protocol_artifact_kind(obj), summary->sequence, summary->length);
            sly_protocol_channel_release(pc, obj, &err);
        }
        sly_networks_shutdown(sim);
        sly_networks_await_terminated(sim, 5000000000LL, &err);
        printf("  artifacts %u, process_packet calls %llu, process_protocol calls %llu\n",
               artifacts, (unsigned long long)sp.packet_calls, (unsigned long long)sp.protocol_calls);

        sly_capture_close(cap);
        sly_networks_close(sim);
    }
    return 0;
}
