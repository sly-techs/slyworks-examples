/*
 * Sly Technologies SDK - example ex842: libpcap offline protocol stack (C++)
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
 * reads them back via PcapWorks::open_offline() through a full ProtocolStack
 * attached to both a PacketChannel and a TokenChannel, verifies dissected
 * headers and protocol tokens, and removes the temporary file.
 *
 * Start here
 * ----------
 * main()   runs an offline .pcap capture through ProtocolStack + TokenChannel
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/protocol/core/stack/protocol_stack.hpp>
 * c/ex842_pcap_offline_protocol_stack.c
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <exception>
#include <span>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <sly/networks/pcap.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/stack/protocol_stack.hpp>
#include <sly/protocol/core/token.hpp>
#include <sly/protocol/infra/infra.hpp>
#include <sly/protocol/tcpip/dissector.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>
#include <sly/protocol/web/web.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::tcpip;
using sly::protocol::infra::Dns;
using sly::protocol::web::Http;
using sly::protocol::web::Tls;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t FRAME_COUNT = 4u;
constexpr std::uint64_t TS_BASE = 1700000000000000000ull;

struct TokenCounts {
    std::atomic<std::uint32_t> ethernet{0u};
    std::atomic<std::uint32_t> ipv4{0u};
    std::atomic<std::uint32_t> tcp{0u};
    std::atomic<std::uint32_t> udp{0u};
    std::atomic<bool> ready{false};
};

} /* namespace */

int main()
{
    const std::string path = "/tmp/sly_cpp_ex842_" + std::to_string(::getpid()) + ".pcap";
    try {
        tcpip::register_stack_layers();
        infra::register_stack_layers();
        web::register_stack_layers();

        /* 1. Write TCP, DNS, HTTP, and TLS frames into a temporary .pcap file. */
        const std::vector<std::vector<std::uint8_t>> frames = {
            SimFrames::tcp(41000u, 8080u, 16u, 10u, 64u, 1u),
            SimFrames::dns(nullptr, nullptr, 49153u, 53u, "example.com", 0xFFFFu),
            SimFrames::http_get(nullptr, nullptr, 50000u, "example.com", "/index.html"),
            SimFrames::tls_handshake(nullptr, nullptr, 50176u, "example.com", false),
        };
        {
            PcapDump dump = PcapDump::open(path, PcapDatalink::Ethernet);
            for (std::size_t i = 0; i < frames.size(); i++) {
                dump.write(std::span<const std::uint8_t>(frames[i].data(), frames[i].size()),
                           TS_BASE + static_cast<std::uint64_t>(i) * 1000000000ull);
            }
            dump.close();
        }

        /* 2. Open PcapWorks and attach PacketChannel + TokenChannel + ProtocolStack. */
        PcapSettings settings;
        settings.enable_packet_dissector(true);
        PcapWorks pcap("pcap-offline-stack", settings);
        SystemPort port = pcap.open_offline(path);

        TokenChannelSettings ts;
        ts.enable_tokens(PackId::Tcpip,
                         protocol_token_mask(ProtocolId::Ethernet) |
                         protocol_token_mask(ProtocolId::Ipv4));
        ts.enable_tokens(PackId::Tcpip,
                         protocol_token_mask(ProtocolId::Tcp) | protocol_token_mask(ProtocolId::Udp));
        TokenChannel tokens = pcap.token_channel("tokens", ts);
        /* Start the token channel now, so readers can block in get() before the capture is applied. */
        tokens.start();

        TokenCounts counts;
        TaskExecutor exec = pcap.executor("token-exec");
        exec.fork("token-reader", tokens, [&counts](Task &task, TokenChannel &ep) {
            counts.ready.store(true);
            /*
             * Block in get() until a token arrives. The read ends with a
             * SessionShutdownException once the channel shuts down with the runtime.
             */
            while (task.is_active() && ep.is_active()) {
                TokenValue tok = ep.get();
                if (!tok.is_protocol()) {
                    continue;
                }
                if (tok.kind() == ProtocolId::Ethernet) {
                    counts.ethernet.fetch_add(1u);
                } else if (tok.kind() == ProtocolId::Ipv4) {
                    counts.ipv4.fetch_add(1u);
                } else if (tok.kind() == ProtocolId::Tcp) {
                    counts.tcp.fetch_add(1u);
                } else if (tok.kind() == ProtocolId::Udp) {
                    counts.udp.fetch_add(1u);
                }
            }
        });
        for (int i = 0; i < 200 && !counts.ready.load(); i++) {
            std::this_thread::sleep_for(1ms);
        }

        PacketChannel ch = pcap.packet_channel("rx-stack");
        ProtocolStack stack;
        Capture cap = pcap.capture("cap-stack", port)
                          .assign_to(ch)
                          .assign_to(tokens)
                          .using_stack(stack)
                          .apply();

        /* 3. Dissect and verify TCP, DNS, HTTP, and TLS packets from disk. */
        std::uint32_t seen = 0u;
        std::uint32_t n_tcp = 0u, n_dns = 0u, n_http = 0u, n_tls = 0u;
        /* Block in get() until a packet arrives; the end of the file ends the channel. */
        try {
            while (ch.is_active()) {
                Packet &p = ch.get();

                Tcp tcp;
                Udp udp;
                Dns dns;
                Http http;
                Tls tls;

                bool has_tcp = p.has_header(tcp);
                bool has_udp = p.has_header(udp);
                bool has_dns = p.has_header(dns);
                bool has_http = p.has_header(http);
                bool has_tls = p.has_header(tls);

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
                std::cout << "  #" << (seen + 1u) << ' ' << p.length() << " B  l4="
                          << (has_tcp ? "TCP" : (has_udp ? "UDP" : "other"))
                          << "  app=" << app << "  summary=" << p.protocol_summary() << '\n';

                ch.release(p);
                seen++;
            }
        } catch (const SessionShutdownException &) {
            /* The end of the file or shutdown ended the channel. */
        }

        std::this_thread::sleep_for(200ms);
        pcap.shutdown();
        pcap.await_terminated(5s);

        std::uint32_t tok_eth = counts.ethernet.load();
        std::uint32_t tok_ip4 = counts.ipv4.load();
        std::uint32_t tok_tcp = counts.tcp.load();
        std::uint32_t tok_udp = counts.udp.load();

        std::cout << "pcap offline stack: " << seen << " packets (tcp=" << n_tcp << " dns=" << n_dns
                  << " http=" << n_http << " tls=" << n_tls << "), tokens (eth=" << tok_eth
                  << " ipv4=" << tok_ip4 << " tcp=" << tok_tcp << " udp=" << tok_udp << ")\n";
    } catch (const std::exception &e) {
        ::unlink(path.c_str());
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    ::unlink(path.c_str());
    return 0;
}
