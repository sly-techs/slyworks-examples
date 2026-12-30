/*
 * Sly Technologies SDK - Java example ex870: enumerate Napatech ports
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.List;

import com.slytechs.slyworks.backend.napatech.NapatechSettings;
import com.slytechs.slyworks.backend.napatech.NapatechWorks;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Opens a {@link NapatechWorks} session and lists all Napatech SmartNIC ports.
 */
public final class Ex870NapatechPorts {

    public static void main(String[] args) {
        try (NapatechWorks w = new NapatechWorks("ex870", new NapatechSettings(), SlyWorks.VERSION)) {
            List<PortInfo> ports = w.ports();
            int n = ports.size();
            System.out.println("ex870: " + n + " Napatech port" + (n == 1 ? "" : "s"));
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
