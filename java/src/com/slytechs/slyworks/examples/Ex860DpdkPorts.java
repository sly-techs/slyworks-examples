/*
 * Sly Technologies SDK - Java example ex860: enumerate DPDK ports
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.List;

import com.slytechs.slyworks.backend.dpdk.DpdkSettings;
import com.slytechs.slyworks.backend.dpdk.DpdkWorks;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Opens a {@link DpdkWorks} session (defaulting to a virtual {@code net_ring0}
 * device with {@code --no-huge --no-pci --no-telemetry}) and lists its ports.
 */
public final class Ex860DpdkPorts {

    public static void main(String[] args) {
        boolean live = false;
        for (String a : args) {
            if ("--live".equals(a)) {
                live = true;
            }
        }

        DpdkSettings settings = new DpdkSettings();
        if (!live) {
            settings.noHuge(true).noPci(true).noTelemetry(true).vdevs("net_ring0");
        }

        try (DpdkWorks w = new DpdkWorks("ex860", settings, SlyWorks.VERSION)) {
            List<PortInfo> ports = w.ports();
            int n = ports.size();
            System.out.println("ex860: " + n + " DPDK port" + (n == 1 ? "" : "s")
                    + " (" + (live ? "live" : "virtual devices") + ")");
            for (PortInfo pi : ports) {
                System.out.println("  port " + pi.portId() + ": " + pi.name()
                        + " link=" + (pi.isLinkUp() ? "up" : "down")
                        + " speed=" + pi.linkSpeedMbps() + " Mbps"
                        + " mtu=" + pi.mtu()
                        + " l2=" + pi.l2Type()
                        + " mac=" + (pi.hasMacAddress() ? pi.macAddress().orElseThrow() : "-"));
            }
            w.shutdown();
            w.awaitTerminated(Duration.ofSeconds(5));
        }
    }
}
