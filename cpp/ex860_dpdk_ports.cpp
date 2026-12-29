/*
 * Sly Technologies SDK - example ex860: DPDK port listing and information (C++)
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
 * Opens a DpdkWorks session and lists every DPDK Ethernet port with its
 * name, link state, link speed, MTU and link-layer type. Without arguments
 * the example runs without privileges: DpdkSettings starts the DPDK
 * environment abstraction layer (EAL) with --no-huge --no-pci
 * --no-telemetry and the net_ring0 virtual device. With --live it uses the
 * default EAL arguments, which probe the PCI devices bound to a DPDK
 * driver and normally need hugepages and device permissions.
 *
 * Start here
 * ----------
 * main()   opens DpdkWorks and prints the DPDK port list
 *
 * See also
 * --------
 * <sly/networks/dpdk.hpp>
 * c/ex860_dpdk_ports.c
 */

#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>
#include <string_view>

#include <sly/networks/dpdk.hpp>
#include <sly/protocol/core/l2_frame_type.hpp>

int main(int argc, char **argv)
{
    using sly::networks::PortInfo;
    using sly::networks::dpdk::DpdkSettings;
    using sly::networks::dpdk::DpdkWorks;

    bool live = false;
    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "--live") == 0) {
            live = true;
        }
    }


    DpdkSettings settings;
    if (!live) {
        settings.no_huge().no_pci().no_telemetry().vdev("net_ring0");
    }

    try {
        DpdkWorks w("ex860", settings);
        std::uint32_t n = w.port_count();
        std::cout << "ex860: " << n << " DPDK port" << (n == 1u ? "" : "s") << " ("
                  << (live ? "live" : "virtual devices") << ")\n";
        for (const PortInfo &pi : w.ports()) {
            std::cout << "  port " << pi.port_id() << ": " << pi.name() << " link="
                      << (pi.link_up() ? "up" : "down") << " speed=" << pi.link_speed_mbps()
                      << " Mbps mtu=" << pi.mtu() << " l2=" << pi.l2_name() << " mac=";
            if (pi.has_mac_address()) {
                std::cout << pi.mac_address();
            } else {
                std::cout << '-';
            }
            std::cout << '\n';
        }
    } catch (const std::exception &e) {
        std::cerr << "ex860: cannot open DPDK session: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
