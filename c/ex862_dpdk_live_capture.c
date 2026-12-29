/*
 * Sly Technologies SDK - example ex862: DPDK live capture (C)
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
 * Captures and dissects packets from DPDK ports.
 *
 * In its default mode (used by automated tests), the example starts the DPDK
 * EAL unprivileged with --no-huge --no-pci --no-telemetry and the net_ring0
 * virtual device, transmits four synthetic Ethernet/IPv4/UDP frames, captures
 * them back through a Capture and PacketChannel, and prints each dissected
 * frame.
 *
 * With --live, the example opens all live DPDK PCI ports, starts a Capture on
 * each port so the NIC PHYs negotiate link, waits briefly for link-up, prints
 * the refreshed per-port link state (name, link, speed, MTU), captures live
 * frames with IPv4/UDP dissection, and prints per-port packet counts.
 *
 * Options:
 *   --live           open live DPDK PCI ports instead of net_ring0
 *   --count <N>      stop after capturing N frames (default: 20 live, 4 virtual)
 *   --seconds <S>    maximum capture duration in seconds (default: 5 live, 2 virtual)
 *   --link-wait <S>  maximum seconds to wait for live link-up (default: 10)
 *
 * Start here
 * ----------
 * main()   parses options and runs virtual or live DPDK capture
 *
 * See also
 * --------
 * <sly/networks/dpdk.h>
 * cpp/ex862_dpdk_live_capture.cpp
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sly/common/version.h>
#include <sly/networks/capture.h>
#include <sly/networks/channel.h>
#include <sly/networks/dpdk.h>
#include <sly/networks/runtime.h>
#include <sly/networks/transmit.h>
#include <sly/networks/works.h>
#include <sly/protocol/core/address/ip4_address.h>
#include <sly/protocol/core/l2_frame_type.h>
#include <sly/protocol/core/packet.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/tcpip/ip4/ip4.h>
#include <sly/protocol/tcpip/udp/udp.h>

#define EX832_MAX_PORTS 32u
#define EX832_FRAME_LEN 64u

struct port_worker {
    uint32_t port_id;
    char name[SLY_PORT_NAME_MAX];
    sly_packet_channel_t *channel;
    sly_capture_t *capture;
    pthread_t thread;
    bool thread_started;
    _Atomic uint64_t rx_count;
    _Atomic uint64_t *total_rx;
    _Atomic uint32_t *printed;
    uint32_t max_count;
    uint32_t max_print;
    pthread_mutex_t *print_mu;
};

static double monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&ts, NULL);
}

static void print_dissected_frame(const struct port_worker *pw, sly_packet_t *p)
{
    sly_ip4_t ip4;
    sly_udp_t udp;
    sly_ip4_init(&ip4);
    sly_udp_init(&udp);

    uint64_t fnum = sly_packet_frame_number(p);
    uint32_t len = sly_packet_length(p);

    if (sly_packet_has_header(p, &ip4.hdr) && sly_packet_has_header(p, &udp.hdr)) {
        char src_ip[32];
        char dst_ip[32];
        sly_ip4_address_format_u32(sly_ip4_src(&ip4), src_ip, sizeof src_ip);
        sly_ip4_address_format_u32(sly_ip4_dst(&ip4), dst_ip, sizeof dst_ip);
        printf("  [port %u %s] frame %llu: len=%u UDP %s:%u -> %s:%u ttl=%u\n",
               pw->port_id, pw->name, (unsigned long long)fnum, len,
               src_ip, (unsigned)sly_udp_src_port(&udp),
               dst_ip, (unsigned)sly_udp_dst_port(&udp),
               (unsigned)sly_ip4_ttl(&ip4));
    } else if (sly_packet_has_header(p, &ip4.hdr)) {
        char src_ip[32];
        char dst_ip[32];
        sly_ip4_address_format_u32(sly_ip4_src(&ip4), src_ip, sizeof src_ip);
        sly_ip4_address_format_u32(sly_ip4_dst(&ip4), dst_ip, sizeof dst_ip);
        printf("  [port %u %s] frame %llu: len=%u IPv4 %s -> %s ttl=%u\n",
               pw->port_id, pw->name, (unsigned long long)fnum, len,
               src_ip, dst_ip, (unsigned)sly_ip4_ttl(&ip4));
    } else {
        printf("  [port %u %s] frame %llu: len=%u\n",
               pw->port_id, pw->name, (unsigned long long)fnum, len);
    }
}

static void *rx_worker_main(void *arg)
{
    struct port_worker *pw = (struct port_worker *)arg;
    sly_error_info_t err;
    sly_error_info_init(&err);

    while (sly_packet_channel_is_active(pw->channel)) {
        sly_packet_t *p = sly_packet_channel_get(pw->channel, &err);
        if (p == NULL) {
            break;
        }
        atomic_fetch_add(&pw->rx_count, 1u);
        uint64_t total = atomic_fetch_add(pw->total_rx, 1u) + 1u;
        uint32_t idx = atomic_fetch_add(pw->printed, 1u);
        if (idx < pw->max_print) {
            pthread_mutex_lock(pw->print_mu);
            print_dissected_frame(pw, p);
            pthread_mutex_unlock(pw->print_mu);
        }
        (void)sly_packet_channel_release(pw->channel, p, &err);
        if (pw->max_count > 0u && total >= pw->max_count) {
            break;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    bool live = false;
    uint32_t max_count = 0u;
    uint32_t max_seconds = 0u;
    uint32_t link_wait = 10u;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            continue;
        } else if (strcmp(argv[i], "--live") == 0) {
            live = true;
        } else if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            max_count = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            max_seconds = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--link-wait") == 0 && i + 1 < argc) {
            link_wait = (uint32_t)strtoul(argv[++i], NULL, 10);
        }
    }
    if (max_count == 0u) {
        max_count = live ? 20u : 4u;
    }
    if (max_seconds == 0u) {
        max_seconds = live ? 5u : 2u;
    }


    sly_dpdk_settings_t settings;
    sly_dpdk_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);
    const char *vdevs[] = {"net_ring0"};
    if (live) {
        settings.eal_flags = SLY_DPDK_EAL_NO_TELEMETRY;
    } else {
        settings.eal_flags = SLY_DPDK_EAL_NO_HUGE | SLY_DPDK_EAL_NO_PCI | SLY_DPDK_EAL_NO_TELEMETRY;
        settings.vdevs = vdevs;
        settings.vdev_count = 1u;
        settings.tx_burst_size = 1u;
    }

    sly_error_info_t err;
    sly_error_info_init(&err);
    sly_networks_t *w = sly_dpdk_open("ex862", SLY_VERSION, &settings, &err);
    if (w == NULL) {
        fprintf(stderr, "ex862: open failed: %s\n", err.message);
        return 1;
    }

    uint32_t nports = sly_networks_port_count(w);
    if (nports == 0u) {
        fprintf(stderr, "ex862: no DPDK ports found\n");
        sly_networks_close(w);
        return 1;
    }
    if (nports > EX832_MAX_PORTS) {
        nports = EX832_MAX_PORTS;
    }

    struct port_worker workers[EX832_MAX_PORTS];
    memset(workers, 0, sizeof workers);
    _Atomic uint64_t total_rx = 0u;
    _Atomic uint32_t printed = 0u;
    pthread_mutex_t print_mu = PTHREAD_MUTEX_INITIALIZER;

    for (uint32_t i = 0u; i < nports; i++) {
        sly_port_info_t pi;
        sly_port_info_init(&pi);
        if (sly_networks_port_info(w, i, &pi, &err) != SLY_OK) {
            fprintf(stderr, "ex862: port_info(%u) failed: %s\n", i, err.message);
            sly_networks_close(w);
            return 1;
        }
        workers[i].port_id = pi.port_id;
        snprintf(workers[i].name, sizeof workers[i].name, "%s", pi.name);
        workers[i].total_rx = &total_rx;
        workers[i].printed = &printed;
        workers[i].max_count = max_count;
        workers[i].max_print = max_count < 20u ? max_count : 20u;
        workers[i].print_mu = &print_mu;

        char ch_name[48];
        char cap_name[48];
        snprintf(ch_name, sizeof ch_name, "rx-%u", i);
        snprintf(cap_name, sizeof cap_name, "cap-%u", i);

        workers[i].channel = sly_networks_packet_channel(w, ch_name, NULL, &err);
        sly_capture_builder_t *cb = sly_networks_capture(w, cap_name, workers[i].name, &err);
        if (workers[i].channel == NULL || cb == NULL ||
            sly_capture_builder_assign_to(cb, workers[i].channel, &err) != SLY_OK ||
            sly_capture_builder_apply(cb, &workers[i].capture, &err) != SLY_OK) {
            fprintf(stderr, "ex862: capture start on %s failed: %s\n", workers[i].name, err.message);
            sly_networks_close(w);
            return 1;
        }
    }

    if (live) {
        double link_deadline = monotonic_sec() + (double)link_wait;
        while (monotonic_sec() < link_deadline) {
            uint32_t up_count = 0u;
            for (uint32_t i = 0u; i < nports; i++) {
                sly_port_info_t pi;
                sly_port_info_init(&pi);
                if (sly_networks_port_info(w, i, &pi, &err) == SLY_OK && pi.link_up) {
                    up_count++;
                }
            }
            if (up_count == nports) {
                break;
            }
            sleep_ms(100u);
        }
    }

    printf("ex862: %u DPDK %s (%s)\n", nports, nports == 1u ? "port" : "ports",
           live ? "live PCI" : "virtual net_ring0");
    for (uint32_t i = 0u; i < nports; i++) {
        sly_port_info_t pi;
        sly_port_info_init(&pi);
        if (sly_networks_port_info(w, i, &pi, &err) == SLY_OK) {
            printf("  port %u: %s link=%s speed=%u Mbps mtu=%u l2=%s\n",
                   pi.port_id, pi.name, pi.link_up ? "up" : "down",
                   pi.link_speed_mbps, pi.mtu,
                   pi.l2_type == SLY_L2_FRAME_ETHERNET ? "ethernet" : "other");
        }
    }
    fflush(stdout);

    for (uint32_t i = 0u; i < nports; i++) {
        if (pthread_create(&workers[i].thread, NULL, rx_worker_main, &workers[i]) == 0) {
            workers[i].thread_started = true;
        }
    }

    sly_transmit_t *tx = NULL;
    if (!live) {
        sly_packet_channel_t *tx_ch = sly_networks_packet_channel(w, "tx", NULL, &err);
        sly_transmit_builder_t *tb = sly_networks_transmit(w, "tx", &err);
        if (tx_ch == NULL || tb == NULL ||
            sly_transmit_builder_set_ports(tb, "net_ring0", &err) != SLY_OK ||
            sly_transmit_builder_assign_to(tb, tx_ch, &err) != SLY_OK ||
            sly_transmit_builder_apply(tb, &tx, &err) != SLY_OK) {
            fprintf(stderr, "ex862: transmit start failed: %s\n", err.message);
            sly_networks_close(w);
            return 1;
        }
        for (uint32_t i = 0u; i < max_count; i++) {
            uint8_t frame[EX832_FRAME_LEN];
            size_t len = sly_sim_frame_udp(frame, sizeof frame, 5000u, (uint16_t)(9000u + i),
                                                (uint16_t)(EX832_FRAME_LEN - 42u), 30u, 64u, (uint8_t)i);
            sly_packet_t *p = sly_packet_channel_get(tx_ch, &err);
            if (p == NULL) {
                break;
            }
            memcpy(sly_packet_data_mut(p), frame, len);
            sly_packet_descriptor_t desc = sly_packet_get_descriptor(p);
            (void)sly_packet_descriptor_set_length(&desc, (uint32_t)len, &err);
            (void)sly_packet_channel_release(tx_ch, p, &err);
        }
    }

    double t0 = monotonic_sec();
    double deadline = t0 + (double)max_seconds;
    while (monotonic_sec() < deadline) {
        if (atomic_load(&total_rx) >= max_count) {
            break;
        }
        sleep_ms(50u);
    }
    double elapsed = monotonic_sec() - t0;

    if (tx != NULL) {
        sly_transmit_shutdown(tx);
        sly_transmit_close(tx);
    }
    for (uint32_t i = 0u; i < nports; i++) {
        sly_capture_shutdown(workers[i].capture);
    }
    for (uint32_t i = 0u; i < nports; i++) {
        if (workers[i].thread_started) {
            pthread_join(workers[i].thread, NULL);
        }
    }

    uint64_t got = atomic_load(&total_rx);
    printf("ex862: captured %llu %s in %.2f s\n",
           (unsigned long long)got, got == 1u ? "frame" : "frames", elapsed);
    for (uint32_t i = 0u; i < nports; i++) {
        printf("  port %u (%s): %llu frames\n",
               workers[i].port_id, workers[i].name,
               (unsigned long long)atomic_load(&workers[i].rx_count));
    }

    for (uint32_t i = 0u; i < nports; i++) {
        if (workers[i].capture != NULL) {
            sly_capture_close(workers[i].capture);
        }
    }
    sly_networks_close(w);
    return (!live && got != max_count) ? 1 : 0;
}
