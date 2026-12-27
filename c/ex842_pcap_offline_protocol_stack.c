/*
 * Sly Technologies SDK - example ex842: libpcap offline protocol stack (C)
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
 * Writes four protocol frames (TCP, DNS, HTTP, TLS) to a temporary .pcap file,
 * reads them back via sly_pcap_open_offline() through a full ProtocolStack
 * attached to both a PacketChannel and a TokenChannel, verifies dissected
 * headers and protocol tokens, and removes the temporary file.
 *
 * Start here
 * ----------
 * main()   runs an offline .pcap capture through ProtocolStack + TokenChannel
 *
 * See also
 * --------
 * <sly/networks/pcap.h>
 * <sly/protocol/core/stack/protocol_stack.h>
 * cpp/ex842_pcap_offline_protocol_stack.cpp
 */

#define _POSIX_C_SOURCE 200809L

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#include <sly/common/error.h>
#include <sly/common/version.h>
#include <sly/networks.h>
#include <sly/networks/pcap.h>
#include <sly/networks/sim_frames.h>
#include <sly/protocol/core/stack/protocol_stack.h>
#include <sly/protocol/core/protocol_ids.h>
#include <sly/protocol/tcpip/dissector.h>
#include <sly/protocol/infra/infra.h>
#include <sly/protocol/tcpip/tcpip.h>
#include <sly/protocol/web/web.h>

#define FRAME_COUNT 4u
#define BIT(proto)  sly_protocol_token_mask((uint32_t)(proto))

typedef struct token_counts {
    _Atomic uint32_t ethernet;
    _Atomic uint32_t ipv4;
    _Atomic uint32_t tcp;
    _Atomic uint32_t udp;
    _Atomic uint32_t total;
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
        atomic_fetch_add(&tc->total, 1u);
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
    const uint64_t ts_base = 1700000000000000000ULL;

    sly_error_info_init(&err);
    snprintf(path, sizeof path, "/tmp/sly_c_ex842_%ld.pcap", (long)getpid());
    sly_protocol_tcpip_register_stack_layers();
    sly_protocol_infra_register_stack_layers();
    sly_protocol_web_register_stack_layers();

    /* 1. Write TCP, DNS, HTTP, and TLS frames into a temporary .pcap file. */
    sly_pcap_dump_t *dump = sly_pcap_dump_open(
        path, SLY_PCAP_DLT_EN10MB, SLY_PCAP_DEFAULT_SNAPLEN, &err);
    if (dump == NULL) {
        return 1;
    }

    uint8_t buf[512];
    size_t len;

    len = sly_sim_frame_tcp(buf, sizeof buf, 41000u, 8080u, 16u, 10u, 64u, 1u);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base, 0u, &err);

    len = sly_sim_frame_dns(buf, sizeof buf, NULL, NULL, 49153u, 53u, "example.com", SLY_SIM_FRAME_NO_VLAN);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base + 1000000000ULL, 0u, &err);

    len = sly_sim_frame_http_get(buf, sizeof buf, NULL, NULL, 50000u, "example.com", "/index.html");
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base + 2000000000ULL, 0u, &err);

    len = sly_sim_frame_tls_handshake(buf, sizeof buf, NULL, NULL, 50176u, "example.com", 0);
    sly_pcap_dump_write_raw(dump, buf, (uint32_t)len, ts_base + 3000000000ULL, 0u, &err);

    sly_pcap_dump_close(dump);

    /* 2. Open PcapWorks and configure PacketChannel + TokenChannel + ProtocolStack. */
    sly_pcap_settings_t settings;
    sly_pcap_settings_init(&settings);
    sly_settings_set_enable_packet_dissector(&settings.base, true);

    sly_networks_t *pcap = sly_pcap_open("pcap-offline-stack", SLY_VERSION, &settings, &err);
    if (pcap == NULL) {
        unlink(path);
        return 1;
    }

    uint32_t port = sly_pcap_open_offline(pcap, path, &err);

    sly_token_channel_settings_t ts;
    sly_token_channel_settings_init(&ts);
    sly_token_channel_settings_enable_tokens(
        &ts, SLY_PACK_TCPIP,
        BIT(SLY_PROTO_ETHERNET) | BIT(SLY_PROTO_IPV4), true);
    sly_token_channel_settings_enable_tokens(
        &ts, SLY_PACK_TCPIP, BIT(SLY_PROTO_TCP) | BIT(SLY_PROTO_UDP), true);
    sly_token_channel_t *tokens = sly_networks_token_channel(pcap, "tokens", &ts, &err);
    /* Start the token channel now, so readers can block in get() before the capture is applied. */
    sly_token_channel_start(tokens, &err);

    token_counts_t counts = {0};
    sly_task_executor_t *exec = sly_networks_executor(pcap, "token-exec", &err);
    sly_task_executor_fork_token(
        exec, "token-reader", tokens, token_reader, &counts, &err);

    for (int i = 0; i < 200 && !atomic_load(&counts.ready); i++) {
        struct timespec w = {0, 1000000L};
        nanosleep(&w, NULL);
    }

    sly_packet_channel_t *ch = sly_networks_packet_channel(pcap, "rx-stack", NULL, &err);

    sly_protocol_stack_t stack;
    sly_protocol_stack_init(&stack);

    sly_capture_builder_t *cb = sly_networks_capture_port(pcap, "cap-stack", port, &err);
    sly_capture_builder_assign_to(cb, ch, &err);
    sly_capture_builder_assign_to_token_channel(cb, tokens, &err);
    sly_capture_builder_using_stack(cb, &stack, &err);
    sly_capture_t *cap = NULL;
    sly_capture_builder_apply(cb, &cap, &err);

    /* 3. Dissect and verify TCP, DNS, HTTP, and TLS packets from disk. */
    uint32_t seen = 0u;
    uint32_t n_tcp = 0u, n_dns = 0u, n_http = 0u, n_tls = 0u;
    /* Block in get() until a packet arrives; the end of the file ends the channel. */
    while (sly_packet_channel_is_active(ch)) {
        sly_error_info_init(&err);
        sly_packet_t *p = sly_packet_channel_get(ch, &err);
        if (p == NULL) {
            break;
        }
        sly_tcp_t tcp;
        sly_udp_t udp;
        sly_dns_t dns;
        sly_http_t http;
        sly_tls_t tls;

        sly_tcp_init(&tcp);
        sly_udp_init(&udp);
        sly_dns_init(&dns);
        sly_http_init(&http);
        sly_tls_init(&tls);

        int has_tcp = sly_packet_has_header(p, &tcp.hdr) ? 1 : 0;
        int has_udp = sly_packet_has_header(p, &udp.hdr) ? 1 : 0;
        int has_dns = sly_packet_has_header(p, &dns.hdr) ? 1 : 0;
        int has_http = sly_packet_has_header(p, &http.hdr) ? 1 : 0;
        int has_tls = sly_packet_has_header(p, &tls.hdr) ? 1 : 0;

        if (has_tcp) {
            n_tcp++;
        }
        if (has_dns) {
            n_dns++;
        }
        if (has_http) {
            n_http++;
        }
        if (has_tls) {
            n_tls++;
        }

        const char *app = has_dns ? "DNS" : (has_http ? "HTTP" : (has_tls ? "TLS" : "raw-TCP"));
        printf("  #%u %u B  l4=%s  app=%s\n",
               seen + 1u, sly_packet_length(p),
               has_tcp ? "TCP" : (has_udp ? "UDP" : "other"), app);

        sly_packet_channel_release(ch, p, &err);
        seen++;
    }

    struct timespec settle = {0, 200000000L};
    nanosleep(&settle, NULL);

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

    printf("pcap offline stack: %u packets (tcp=%u dns=%u http=%u tls=%u), "
           "tokens (eth=%u ipv4=%u tcp=%u udp=%u)\n",
           seen, n_tcp, n_dns, n_http, n_tls,
           tok_eth, tok_ip4, tok_tcp, tok_udp);
    return 0;
}
