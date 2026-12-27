/*
 * Sly Technologies SDK - C++20 example ex824: TokenChannel protocol token filtering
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
 *    is created with NetWorks::token_channel().
 * 2. Each forked token task receives an endpoint TokenChannel. The endpoint
 *    can select its own tokens with enable_tokens() and disable_tokens().
 * 3. The Capture builder selects tokens for the operation with
 *    enable_tokens() and disable_tokens(). An explicit disable at the
 *    operation level wins over enables at the channel and endpoint levels.
 *
 * A protocol token carries the protocol identifier in its kind, and
 * Token::is_protocol() reports whether a token is a protocol token. On
 * delivery, every endpoint checks the token against its own effective mask
 * and either queues it or skips it. Token bits are compact per-pack bits
 * (protocol_token_bit()), so every protocol of a pack, including protocols
 * with an index of 64 or more such as TCP and UDP, can be selected with
 * protocol_token_mask() or the enable_protocol() helpers.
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
 * <sly/networks.hpp>
 * c/ex824_token_channel_filtering.c
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>

#include <sly/networks.hpp>
#include <sly/networks/sim.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/core/stack/protocol_stack.hpp>
#include <sly/protocol/core/token.hpp>
#include <sly/protocol/tcpip/dissector.hpp>

using namespace sly::networks;
using namespace sly::networks::sim;
using namespace sly::protocol;
using namespace sly::protocol::tcpip;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t kFrameCount = 3u;

struct EndpointStats {
    std::string name;
    std::atomic<TokenChannel::Endpoint> endpoint{};
    std::mutex mutex;
    std::uint32_t ethernet = 0u;
    std::uint32_t vlan = 0u;
    std::uint32_t ipv4 = 0u;
    std::uint32_t ipv6 = 0u;
    std::uint32_t tcp = 0u;
    std::uint32_t udp = 0u;
    std::uint32_t other = 0u;
};

/* Reads protocol tokens from one endpoint until the channel shuts down. */
void endpoint_reader(EndpointStats &st, Task &task, TokenChannel &ep)
{
    st.endpoint.store(ep.endpoint());

    /* Endpoint level selection. */
    if (st.name == "vlan-monitor") {
        /* Wants VLAN tokens in addition to the channel selection. */
        ep.enable_protocol(ProtocolId::Vlan);
    } else if (st.name == "ipv6-monitor") {
        /* Does not want IPv4 tokens: enable_tokens(..., false) equals disable_tokens(). */
        ep.enable_protocol(ProtocolId::Ipv4, false);
        ep.enable_protocol(ProtocolId::Ipv6);
        /* Does not want UDP tokens either; UDP has protocol index 0x41. */
        ep.disable_protocol(ProtocolId::Udp);
    }

    /*
     * Block in get() until a token arrives. The read ends with a
     * SessionShutdownException once the channel shuts down with the runtime.
     */
    while (task.is_active() && ep.is_active()) {
        TokenValue tok = ep.get();
        if (!tok.is_protocol()) {
            continue;
        }
        std::lock_guard<std::mutex> lock(st.mutex);
        if (tok.kind() == ProtocolId::Ethernet) {
            st.ethernet++;
        } else if (tok.kind() == ProtocolId::Vlan) {
            st.vlan++;
        } else if (tok.kind() == ProtocolId::Ipv4) {
            st.ipv4++;
        } else if (tok.kind() == ProtocolId::Ipv6) {
            st.ipv6++;
        } else if (tok.kind() == ProtocolId::Tcp) {
            st.tcp++;
        } else if (tok.kind() == ProtocolId::Udp) {
            st.udp++;
        } else {
            st.other++;
        }
    }
}

void print_stats(EndpointStats &st)
{
    std::lock_guard<std::mutex> lock(st.mutex);
    TokenChannel::Endpoint ep = st.endpoint.load();
    std::cout << "  endpoint " << ep.endpoint_index() << ' ' << std::left << std::setw(13) << st.name << std::right
              << " ethernet=" << st.ethernet << " vlan=" << st.vlan << " ipv4=" << st.ipv4
              << " ipv6=" << st.ipv6 << " tcp=" << st.tcp << " udp=" << st.udp << " other=" << st.other
              << " filtered=" << ep.filtered() << '\n';
}

} /* namespace */

int main()
{
    std::cout << "token channel filtering:\n";
    try {
        tcpip::register_stack_layers();

        /* 1. Open SimWorks with the packet dissector enabled. */
        SimWorks sim("token-filtering", SimSettings().enable_packet_dissector(true));

        /* 2. Channel level: Ethernet, IPv4, and IPv6 tokens, plus TCP and UDP (protocol indexes 0x40 and 0x41). */
        TokenChannelSettings settings;
        settings.enable_tokens(PackId::Tcpip, protocol_token_mask(ProtocolId::Ethernet) |
                                                  protocol_token_mask(ProtocolId::Ipv4) |
                                                  protocol_token_mask(ProtocolId::Ipv6));
        settings.enable_tokens(PackId::Tcpip,
                               protocol_token_mask(ProtocolId::Tcp) | protocol_token_mask(ProtocolId::Udp));
        TokenChannel tokens = sim.token_channel("tokens", settings);
        /* Start the token channel now, so readers can block in get() before the capture is applied. */
        tokens.start();

        /* 3. Fork three endpoint readers with different endpoint selections. */
        EndpointStats eps[3];
        eps[0].name = "default";
        eps[1].name = "vlan-monitor";
        eps[2].name = "ipv6-monitor";
        TaskExecutor exec = sim.executor("readers");
        for (auto &st : eps) {
            exec.fork(st.name.c_str(), tokens,
                      [&st](Task &task, TokenChannel &ep) { endpoint_reader(st, task, ep); });
        }
        /* Give the readers time to bind their endpoints and set endpoint selections. */
        for (int i = 0; i < 200 && (!eps[0].endpoint.load().valid() || !eps[1].endpoint.load().valid() ||
                                    !eps[2].endpoint.load().valid()); ++i) {
            std::this_thread::sleep_for(1ms);
        }

        /* 4. Capture sim0 into a PacketChannel and the TokenChannel. */
        VirtualPort sim0 = sim.create_virtual_port("sim0");
        PacketChannel ch = sim.packet_channel("rx-0");
        ProtocolStack stack;

        Capture cap = sim.capture("cap", sim0)
                          .assign_to(ch)
                          .assign_to(tokens)
                          .using_stack(stack)
                          /* Operation level: VLAN is suppressed everywhere. */
                          .disable_protocol(ProtocolId::Vlan)
                          .apply();

        std::cout << "production mask (tcpip pack): 0x" << std::hex << tokens.effective_tokens(PackId::Tcpip)
                  << std::dec << '\n';

        /* 5. Send three frames and drain the PacketChannel. */
        /* Frame 0: Ethernet + VLAN (VID 100) + IPv4 + UDP. */
        sim.send(sim0, SimFrames::vlan_udp());
        /* Frame 1: Ethernet + IPv4 + TCP (dst 80). */
        sim.send(sim0, SimFrames::tcp(1234u, 80u, 8u, 2u, 64u, 'H'));
        /* Frame 2: Ethernet + IPv6 + TCP. */
        sim.send(sim0, SimFrames::tcp6());
        for (std::uint32_t i = 0; i < kFrameCount; ++i) {
            Packet &p = ch.get();
            ch.release(p);
        }

        /* Let the readers drain their endpoints before shutdown. */
        std::this_thread::sleep_for(300ms);

        sim.shutdown();
        sim.await_terminated(5s);

        /* 6. Print the tokens each endpoint received. */
        for (auto &st : eps) {
            if (st.endpoint.load().valid()) {
                print_stats(st);
            }
        }
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
