/*
 * Sly Technologies SDK - Java example ex872: Napatech SmartNIC live capture
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.List;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.napatech.NapatechSettings;
import com.slytechs.slyworks.backend.napatech.NapatechWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.PortFilter;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Captures and dissects live frames from a Napatech SmartNIC port (default {@code nt4}).
 */
public final class Ex872NapatechLiveCapture {

    public static void main(String[] args) {
        Tcpip.isSupported();
        String device = args.length > 0 ? args[0] : "nt4";
        int count = args.length > 1 ? Integer.parseInt(args[1]) : 10;

        NapatechSettings settings = new NapatechSettings();
        settings.packetDissector(true);

        try (NapatechWorks session = new NapatechWorks("ex872", settings, SlyWorks.VERSION)) {
            List<PortInfo> matched = session.ports(new PortFilter().matchIfPresent(device));
            String port = matched.isEmpty() ? device : matched.get(0).name();

            PacketChannel rx = session.packetChannel("rx");
            Capture cap = session.capture("cap", port).assignTo(rx).apply();
            System.out.println("ex872: capturing " + count + " frames on " + port);

            Ip4 ip4 = new Ip4();
            Udp udp = new Udp();
            Tcp tcp = new Tcp();
            int got = 0;
            while (got < count && rx.isActive()) {
                Packet p = rx.get();
                got++;
                StringBuilder sb = new StringBuilder("  frame ")
                        .append(p.frameNumber()).append(": length=").append(p.length());
                if (p.hasHeader(ip4)) {
                    if (p.hasHeader(udp)) {
                        sb.append(" UDP ").append(ip4.src()).append(':').append(udp.srcPort())
                                .append(" -> ").append(ip4.dst()).append(':').append(udp.dstPort());
                    } else if (p.hasHeader(tcp)) {
                        sb.append(" TCP ").append(ip4.src()).append(':').append(tcp.srcPort())
                                .append(" -> ").append(ip4.dst()).append(':').append(tcp.dstPort());
                    }
                }
                System.out.println(sb);
                rx.release(p);
            }

            session.shutdown();
            session.awaitTerminated(Duration.ofSeconds(5));
        }
    }
}
