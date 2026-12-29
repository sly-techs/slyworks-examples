/*
 * Sly Technologies SDK - example ex846: offline pcap, tokens and protocol artifacts in one pass (C++)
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
 * artifacts emitted by a ProtocolProcessor, and a TokenChannel with protocol
 * tokens. The token selection uses enable_tokens() with its bool overload, and
 * the session
 * sizes its receive buffers for jumbo frames and TSO super-frames. The
 * temporary file is removed at the end.
 *
 * Start here
 * ----------
 * main()   runs one offline ProtocolStack pass into PacketChannel, ProtocolChannel, and TokenChannel
 *
 * See also
 * --------
 * <sly/networks/pcap.hpp>
 * <sly/protocol/core/stack/processor.hpp>
 * c/ex846_pcap_offline_tokens_and_artifacts.c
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
#include <sly/protocol/core/protocol_artifact.hpp>
#include <sly/protocol/core/stack/processor.hpp>
#include <sly/protocol/core/stack/protocol_stack.hpp>
#include <sly/protocol/core/token.hpp>
#include <sly/protocol/tcpip/dissector.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

using namespace sly::networks;
using namespace sly::networks::pcap;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::tcpip;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t FRAME_COUNT = 4u;
constexpr std::uint64_t TS_BASE = 1700000000000000000ull;
constexpr std::uint32_t KIND_FRAME_INFO = 0x1001u;

/* One artifact per packet: its sequence number and captured length. */
struct FrameInfo : ProtocolArtifact {
    FrameInfo() noexcept : ProtocolArtifact(KIND_FRAME_INFO) {}
    std::uint32_t sequence = 0u;
    std::uint32_t length = 0u;
};

class FrameInfoProcessor : public ProtocolProcessor {
public:
    void process_protocol(ProtocolArtifact *, ProcessorContext &ctx, LayerContext &layer) noexcept override
    {
        const std::uint64_t idx = calls++;
        std::uint32_t length = 0u;
        if (layer.packet() != nullptr) {
            Packet p(layer.packet());
            Tcp tcp;
            Udp udp;
            length = p.length();
            tcp_packets += p.has_header(tcp) ? 1u : 0u;
            udp_packets += p.has_header(udp) ? 1u : 0u;
        }
        FrameInfo &info = infos[idx % FRAME_COUNT];
        info.kind(KIND_FRAME_INFO);
        info.sequence = static_cast<std::uint32_t>(idx + 1u);
        info.length = length;
        ctx.emit_artifact(info);
        std::cout << "  packet #" << (idx + 1u) << ' ' << length << " B\n";
    }

    std::uint64_t calls = 0u;
    std::uint32_t tcp_packets = 0u;
    std::uint32_t udp_packets = 0u;
    FrameInfo infos[FRAME_COUNT]{};
};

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
    const std::string path = "/tmp/sly_cpp_ex846_" + std::to_string(::getpid()) + ".pcap";
    try {
        tcpip::register_stack_layers();

        /* 1. Write two TCP and two UDP frames to a temporary .pcap file. */
        const std::vector<std::vector<std::uint8_t>> frames = {
            SimFrames::tcp(41000u, 8080u, 16u, 10u, 64u, 1u),
            SimFrames::udp(6000u, 6001u, 1u, 64u, 60u, 30u),
            SimFrames::tcp(41001u, 8080u, 16u, 11u, 64u, 2u),
            SimFrames::udp(6002u, 6003u, 2u, 64u, 68u, 30u),
        };
        {
            PcapDump dump = PcapDump::open(path, PcapDatalink::Ethernet);
            for (std::size_t i = 0; i < frames.size(); i++) {
                dump.write(std::span<const std::uint8_t>(frames[i].data(), frames[i].size()),
                           TS_BASE + static_cast<std::uint64_t>(i) * 1000000000ull);
            }
            dump.close();
        }

        /* 2. Receive buffers sized for jumbo frames, then for TSO super-frames. */
        PcapSettings settings;
        settings.enable_packet_dissector(true).enable_jumbo_frames(true);
        settings.enable_tso(true);
        settings.packet_size(kJumboSnaplen);
        std::cout << "rx buffers: snaplen " << settings.snaplen() << ", packet_size " << settings.packet_size() << '\n';

        PcapWorks pcap("pcap-tokens-artifacts", settings);
        SystemPort port = pcap.open_offline(path);

        /* 3. TokenChannel: Ethernet and IPv4 on, TCP on, UDP explicitly off. */
        TokenChannelSettings ts;
        ts.enable_tokens(PackId::Tcpip,
                         protocol_token_mask(ProtocolId::Ethernet) | protocol_token_mask(ProtocolId::Ipv4), true);
        ts.enable_tokens(PackId::Tcpip, protocol_token_mask(ProtocolId::Tcp), true)
          .disable_tokens(PackId::Tcpip, protocol_token_mask(ProtocolId::Udp));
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

        /*
         * 4. One capture, one ProtocolStack pass: the PacketChannel receives
         * the packets, the TokenChannel the tokens, and a ProtocolChannel
         * assigned to the same Capture turns each packet into an artifact
         * through the FrameInfoProcessor.
         */
        FrameInfoProcessor processor;
        PacketChannel packets = pcap.packet_channel("rx-offline");
        ProtocolChannel<FrameInfo> artifacts =
            pcap.protocol_channel<FrameInfo>("artifacts", ProtocolChannelSettings().processor(processor));
        ProtocolStack stack;
        Capture cap = pcap.capture("cap-offline", port)
                          .assign_to(packets)
                          .assign_to(artifacts)
                          .assign_to(tokens)
                          .using_stack(stack)
                          .apply();

        std::uint32_t n_artifacts = 0u;
        /* Block in get() until an artifact arrives; the end of the file ends the channel. */
        try {
            while (n_artifacts < FRAME_COUNT && artifacts.is_active()) {
                FrameInfo &info = artifacts.get();
                n_artifacts++;
                std::cout << "  artifact #" << n_artifacts << " sequence " << info.sequence << " length " << info.length << '\n';
                artifacts.release(info);
            }
        } catch (const SessionShutdownException &) {
        }

        std::uint32_t n_packets = 0u;
        try {
            while (n_packets < FRAME_COUNT && packets.is_active()) {
                Packet &pkt = packets.get();
                n_packets++;
                packets.release(pkt);
            }
        } catch (const SessionShutdownException &) {
        }

        std::this_thread::sleep_for(200ms);
        pcap.shutdown();
        pcap.await_terminated(5s);

        std::uint32_t tok_eth = counts.ethernet.load();
        std::uint32_t tok_ip4 = counts.ipv4.load();
        std::uint32_t tok_tcp = counts.tcp.load();
        std::uint32_t tok_udp = counts.udp.load();

        std::cout << "pcap offline tokens and artifacts: packets " << processor.calls
                  << " (tcp=" << processor.tcp_packets << " udp=" << processor.udp_packets
                  << "), artifacts " << n_artifacts << ", tokens (eth=" << tok_eth << " ipv4=" << tok_ip4
                  << " tcp=" << tok_tcp << " udp=" << tok_udp << ")\n";
    } catch (const std::exception &e) {
        ::unlink(path.c_str());
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    ::unlink(path.c_str());
    return 0;
}
