/*
 * Sly Technologies SDK - example ex870: Napatech port listing and information (C++)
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
 * Opens a NapatechWorks session and lists every Napatech port with its
 * name, live link state, link speed, MTU and link-layer type.
 *
 * Start here
 * ----------
 * main()   opens NapatechWorks and prints the Napatech port list
 *
 * See also
 * --------
 * <sly/networks/napatech.hpp>
 * c/ex870_napatech_ports.c
 */

#include <cstdint>
#include <iostream>
#include <vector>

#include <sly/networks/napatech.hpp>

int main()
{
    using sly::networks::PortInfo;
    using sly::networks::napatech::NapatechWorks;


    try {
        NapatechWorks w("ex870");
        const std::uint32_t n = w.port_count();
        std::cout << "ex870: " << n << " Napatech port" << (n == 1u ? "" : "s") << '\n';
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
        std::cerr << "ex870: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
