/*
 * Sly Technologies SDK - example ex802: packet text formatting (C)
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
 * Captures Ethernet/IPv4/TCP and Ethernet/IPv4/UDP frames from a VirtualPort
 * on SimWorks, attaches a TYPE2 descriptor timestamp to each packet, and
 * renders packets as text at SUMMARY, HIGH, and DEBUG detail levels using
 * sly_packet_to_text() and sly_text_renderer_t with FrameTiming.
 *
 * Backend use cases
 * -----------------
 * SimWorks provides three simulation modes when simulated ports are enabled:
 *   - SLY_SIM_MODE_SINK     : generates frames from a template / TX sink
 *   - SLY_SIM_MODE_LOOPBACK : TX-to-RX bounded in-memory ring
 *   - SLY_SIM_MODE_PLAYLIST : pre-loaded ordered frame queue
 * This example uses SimWorks with an explicit VirtualPort (0 simulated ports)
 * and direct sly_sim_send() delivery. The same capture and rendering
 * code (minus simulation frame injection) runs unchanged on PcapWorks,
 * DpdkWorks, and NapatechWorks.
 *
 * Start here
 * ----------
 * main()   captures frames on a VirtualPort and renders each detail level
 *
 * See also
 * --------
 * <sly/common/text/text.h>
 * <sly/protocol/core/text.h>
 * cpp/ex802_packet_text_format.cpp
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sly/common/text/text.h>
#include <sly/common/time/timestamp.h>
#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/executor.h>
#include <sly/networks/runtime.h>
#include <sly/networks/sim.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/descriptor/descriptor.h>
#include <sly/protocol/core/text.h>
#include <sly/protocol/core/tracker.h>

#define BASE_EPOCH_NS 1700000000000000000LL
#define STEP_MS       10LL

struct render_ctx {
    sly_renderer_t *renderer;
    sly_frame_timing_tracker_t timing;
    uint32_t rendered;
};

/* Renders each captured frame at a different detail level. */
static sly_err_t render_worker(sly_task_t *task, sly_packet_channel_t *ch, void *arg)
{
    (void)task;
    struct render_ctx *rc = (struct render_ctx *)arg;
    sly_error_info_t err;
    sly_error_info_init(&err);

    while (sly_packet_channel_is_active(ch)) {
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        uint32_t idx = rc->rendered + 1u;

        /* Stamp the frame 10 ms after the previous one (TYPE2 descriptor from the Capture builder). */
        sly_packet_descriptor_t desc = sly_packet_get_descriptor(p);
        sly_timestamp_t base;
        sly_timestamp_t ts;
        sly_timestamp_of_epoch_nanos(&base, BASE_EPOCH_NS, &err);
        sly_timestamp_plus_millis(&base, (int64_t)(idx - 1u) * STEP_MS, &ts, &err);
        sly_packet_descriptor_set_timestamp(&desc, &ts, &err);
        sly_frame_timing_tracker_update(&rc->timing, p);

        if (idx == 1u) {
            printf("=== frame %u, detail SUMMARY ===\n", idx);
            sly_text_t *t = sly_packet_to_text(p, SLY_DETAIL_SUMMARY, &err);
            if (t != NULL) {
                fputs(sly_text_data(t), stdout);
                sly_text_release(t);
            }
        } else if (idx == 2u) {
            printf("\n=== frame %u, detail HIGH ===\n", idx);
            sly_text_t *t = sly_packet_to_text(p, SLY_DETAIL_HIGH, &err);
            if (t != NULL) {
                fputs(sly_text_data(t), stdout);
                sly_text_release(t);
            }
        } else {
            /* DEBUG adds frame timing, passed to the renderer as a context. */
            sly_frame_timing_t timing;
            sly_frame_timing_tracker_timing(&rc->timing, &timing);
            sly_contexts_t ctx_node = { sly_frame_timing_key(), &timing, NULL };
            char buf[8192];

            printf("\n=== frame %u, detail DEBUG ===\n", idx);
            int64_t n = sly_renderer_render_to(rc->renderer, sly_packet_emitter(), p,
                                                    SLY_DETAIL_DEBUG, &ctx_node,
                                                    buf, sizeof buf, &err);
            if (n > 0) {
                fputs(buf, stdout);
            }
        }

        sly_packet_channel_release(ch, p, &err);
        rc->rendered++;
    }
    return SLY_OK;
}

int main(void)
{
    sly_error_info_t err;
    sly_sim_settings_t settings;
    sly_capture_t *capture = NULL;
    uint8_t frame[128];
    size_t len;

    sly_error_info_init(&err);

    /* 1. Open SimWorks with the packet dissector enabled and create a VirtualPort. */
    sly_sim_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    sly_networks_t *sim = sly_sim_open("packet-text-format", SLY_VERSION, &settings, &err);
    if (sim == NULL) {
        fprintf(stderr, "cannot open SimWorks: %s\n", err.message);
        return 1;
    }
    sly_virtual_port_t *sim0 = sly_networks_create_virtual_port(sim, "sim0", NULL, &err);

    /* 2. Capture sim0 into a PacketChannel, with TYPE2 descriptors that carry timestamps. */
    sly_packet_channel_t *channel = sly_networks_packet_channel(sim, "rx-0", 0u, &err);
    sly_capture_builder_t *cb = sly_networks_capture(sim, "cap", NULL, &err);
    sly_capture_builder_set_virtual_port(cb, sim0, &err);
    sly_capture_builder_assign_to(cb, channel, &err);
    sly_capture_builder_set_descriptor_type(cb, SLY_DESCRIPTOR_TYPE2, &err);
    if (sly_capture_builder_apply(cb, &capture, &err) != SLY_OK) {
        fprintf(stderr, "cannot start capture: %s\n", err.message);
        sly_networks_close(sim);
        return 1;
    }

    /* 3. Run the renderer on its own task. */
    struct render_ctx rc;
    memset(&rc, 0, sizeof rc);
    rc.renderer = sly_text_renderer_create(NULL, &err);
    sly_frame_timing_tracker_init(&rc.timing);

    sly_task_executor_t *executor = sly_networks_executor(sim, "render-%d", &err);
    sly_task_executor_fork(executor, "renderer", channel, render_worker, &rc, &err);

    /* 4. Send three frames (TCP, UDP, TCP) into sim0. */
    len = sly_sim_frame_tcp(frame, sizeof frame, 50000u, 443u, 16u, 10u, 64u, 0u);
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);
    len = sly_sim_frame_udp(frame, sizeof frame, 6000u, 6001u, 18u, 20u, 64u, 1u);
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);
    len = sly_sim_frame_tcp(frame, sizeof frame, 50001u, 443u, 16u, 30u, 64u, 2u);
    sly_sim_send(sim, sim0, frame, (uint32_t)len, &err);

    /* 5. Scheduled top-down shutdown cascades to capture, channels, and executor;
          gentle shutdown drains the frames already delivered to the renderer. */
    sly_networks_shutdown_after(sim, 500000000LL, &err);
    sly_networks_await_terminated(sim, -1, &err);

    printf("\npacket text format: %u frames rendered\n", rc.rendered);

    sly_task_executor_destroy(executor);
    sly_capture_close(capture);
    sly_networks_close(sim);
    sly_renderer_destroy(rc.renderer);
    return 0;
}
