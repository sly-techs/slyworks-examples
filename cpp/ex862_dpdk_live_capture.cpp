/*
 * Sly Technologies SDK - example ex862: DPDK live capture (C++)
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
 * Captures and dissects packets from DPDK ports using the C++20 API.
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
 * <sly/networks/dpdk.hpp>
 * c/ex862_dpdk_live_capture.c
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <sly/networks/dpdk.hpp>
#include <sly/networks/sim_frames.hpp>
#include <sly/protocol/tcpip/tcpip.hpp>

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint32_t kFrameLength = 64u;

struct PortWorker {
    std::uint32_t port_id = 0u;
    std::string name;
    std::unique_ptr<sly::networks::PacketChannel> channel;
    std::unique_ptr<sly::networks::Capture> capture;
    std::thread thread;
    std::atomic<std::uint64_t> rx_count{0u};
};

void print_dissected_frame(const PortWorker &pw, sly::networks::Packet &p)
{
    sly::protocol::tcpip::Ip4 ip4;
    sly::protocol::tcpip::Udp udp;

    if (p.has_header(ip4) && p.has_header(udp)) {
        std::cout << "  [port " << pw.port_id << ' ' << pw.name << "] frame " << p.frame_number()
                  << ": len=" << p.length() << " UDP " << ip4.src_address().to_string() << ':' << udp.src_port()
                  << " -> " << ip4.dst_address().to_string() << ':' << udp.dst_port()
                  << " ttl=" << static_cast<unsigned>(ip4.ttl()) << '\n';
    } else if (p.has_header(ip4)) {
        std::cout << "  [port " << pw.port_id << ' ' << pw.name << "] frame " << p.frame_number()
                  << ": len=" << p.length() << " IPv4 " << ip4.src_address().to_string()
                  << " -> " << ip4.dst_address().to_string()
                  << " ttl=" << static_cast<unsigned>(ip4.ttl()) << '\n';
    } else {
        std::cout << "  [port " << pw.port_id << ' ' << pw.name << "] frame " << p.frame_number()
                  << ": len=" << p.length() << '\n';
    }
}

} /* namespace */

int main(int argc, char **argv)
{
    using sly::networks::Capture;
    using sly::networks::Packet;
    using sly::networks::PacketChannel;
    using sly::networks::PacketIterator;
    using sly::networks::PortInfo;
    using sly::networks::sim::SimFrames;
    using sly::networks::Transmit;
    using sly::networks::dpdk::DpdkSettings;
    using sly::networks::dpdk::DpdkWorks;

    bool live = false;
    std::uint32_t max_count = 0u;
    std::uint32_t max_seconds = 0u;
    std::uint32_t link_wait = 10u;

    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "--") == 0) {
            continue;
        } else if (std::strcmp(argv[i], "--live") == 0) {
            live = true;
        } else if (std::strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            max_count = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            max_seconds = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--link-wait") == 0 && i + 1 < argc) {
            link_wait = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        }
    }
    if (max_count == 0u) {
        max_count = live ? 20u : 4u;
    }
    if (max_seconds == 0u) {
        max_seconds = live ? 5u : 2u;
    }


    DpdkSettings settings;
    settings.enable_packet_dissector(true).no_telemetry();
    if (!live) {
        settings.no_huge().no_pci().vdev("net_ring0").tx_burst_size(1u);
    }

    try {
        DpdkWorks w("ex862", settings);
        const std::uint32_t nports = w.port_count();
        if (nports == 0u) {
            std::cerr << "ex862: no DPDK ports found\n";
            return 1;
        }

        std::vector<std::unique_ptr<PortWorker>> workers;
        workers.reserve(nports);
        for (const PortInfo &pi : w.ports()) {
            auto pw = std::make_unique<PortWorker>();
            pw->port_id = pi.port_id();
            pw->name = pi.name();
            const std::string id = std::to_string(pw->port_id);
            pw->channel = std::make_unique<PacketChannel>(w.packet_channel(("rx-" + id).c_str()));
            pw->capture = std::make_unique<Capture>(
                w.capture(("cap-" + id).c_str(), pw->name.c_str()).assign_to(*pw->channel).apply());
            workers.push_back(std::move(pw));
        }

        if (live) {
            const auto link_deadline = Clock::now() + std::chrono::seconds(link_wait);
            while (Clock::now() < link_deadline) {
                std::uint32_t up_count = 0u;
                for (const PortInfo &pi : w.ports()) {
                    if (pi.link_up()) {
                        up_count++;
                    }
                }
                if (up_count == nports) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }

        std::cout << "ex862: " << workers.size() << " DPDK " << (workers.size() == 1u ? "port" : "ports")
                  << " (" << (live ? "live PCI" : "virtual net_ring0") << ")\n";
        for (const PortInfo &pi : w.ports()) {
            std::cout << "  port " << pi.port_id() << ": " << pi.name()
                      << " link=" << (pi.link_up() ? "up" : "down")
                      << " speed=" << pi.link_speed_mbps() << " Mbps"
                      << " mtu=" << pi.mtu()
                      << " l2=" << (pi.is_ethernet() ? "ethernet" : "other") << '\n';
        }
        std::cout.flush();

        std::atomic<std::uint64_t> total_rx{0u};
        std::atomic<std::uint32_t> printed{0u};
        std::mutex print_mu;
        const std::uint32_t max_print = std::min(max_count, 20u);

        for (auto &pw : workers) {
            PortWorker *raw_pw = pw.get();
            pw->thread = std::thread([raw_pw, &total_rx, &printed, &print_mu, max_count, max_print]() {
                PacketIterator iter(*raw_pw->channel);
                for (Packet &p : iter) {
                    raw_pw->rx_count.fetch_add(1u);
                    const std::uint64_t total = total_rx.fetch_add(1u) + 1u;
                    const std::uint32_t idx = printed.fetch_add(1u);
                    if (idx < max_print) {
                        std::lock_guard<std::mutex> lk(print_mu);
                        print_dissected_frame(*raw_pw, p);
                    }
                    if (max_count > 0u && total >= max_count) {
                        break;
                    }
                }
            });
        }

        std::unique_ptr<Transmit> tx;
        if (!live) {
            PacketChannel tx_ch = w.packet_channel("tx");
            tx = std::make_unique<Transmit>(w.transmit("tx").ports("net_ring0").assign_to(tx_ch).apply());
            for (std::uint32_t i = 0u; i < max_count; i++) {
                std::vector<std::uint8_t> f =
                    SimFrames::udp(5000u, static_cast<std::uint16_t>(9000u + i),
                                   static_cast<std::uint8_t>(i), 64u, kFrameLength, 30u);
                Packet &p = tx_ch.get();
                std::memcpy(p.data(), f.data(), f.size());
                p.descriptor().set_length(static_cast<std::uint32_t>(f.size()));
                tx_ch.release(p);
            }
        }

        const auto t0 = Clock::now();
        const auto deadline = t0 + std::chrono::seconds(max_seconds);
        while (Clock::now() < deadline && total_rx.load() < max_count) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        const double elapsed = std::chrono::duration<double>(Clock::now() - t0).count();

        if (tx) {
            tx->shutdown();
        }
        for (auto &pw : workers) {
            pw->capture->shutdown();
        }
        for (auto &pw : workers) {
            if (pw->thread.joinable()) {
                pw->thread.join();
            }
        }

        const std::uint64_t got = total_rx.load();
        std::cout << "ex862: captured " << got << (got == 1u ? " frame in " : " frames in ")
                  << std::fixed << std::setprecision(2) << elapsed << " s\n";
        for (const auto &pw : workers) {
            std::cout << "  port " << pw->port_id << " (" << pw->name << "): "
                      << pw->rx_count.load() << " frames\n";
        }

        return (!live && got != max_count) ? 1 : 0;
    } catch (const std::exception &e) {
        std::cerr << "ex862: " << e.what() << '\n';
        return 1;
    }
}
