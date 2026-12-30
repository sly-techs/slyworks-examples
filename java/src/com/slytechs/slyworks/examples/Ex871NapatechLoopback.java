/*
 * Sly Technologies SDK - Java example ex871: Napatech SmartNIC TX/RX loopback
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.lang.foreign.MemorySegment;
import java.time.Duration;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.napatech.NapatechSettings;
import com.slytechs.slyworks.backend.napatech.NapatechWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.Transmit;

/**
 * Transmits four UDP frames on one Napatech port and receives them on a cabled peer port.
 */
public final class Ex871NapatechLoopback {

    private static final int FRAME_COUNT = 4;

    public static void main(String[] args) {
        Tcpip.isSupported();
        String txPort = args.length > 0 ? args[0] : "nt0";
        String rxPort = args.length > 1 ? args[1] : "nt4";

        NapatechSettings settings = new NapatechSettings();
        settings.packetDissector(true);

        try (NapatechWorks session = new NapatechWorks("ex871", settings, SlyWorks.VERSION)) {
            PacketChannel rx = session.packetChannel("rx");
            Capture cap = session.capture("cap", rxPort).assignTo(rx).apply();
            PacketChannel txCh = session.packetChannel("tx");
            Transmit tx = session.transmit("tx").ports(txPort).assignTo(txCh).apply();

            for (int i = 0; i < FRAME_COUNT; i++) {
                byte[] frame = SimFrames.udp(5000, 9000 + i, i, 64, 64, 30);
                Packet p = txCh.get();
                MemorySegment.copy(MemorySegment.ofArray(frame), 0, p.data(), 0, frame.length);
                p.descriptor().setLength(frame.length);
                txCh.release(p);
            }
            System.out.println("ex871: transmitted " + FRAME_COUNT + " frames on " + txPort);

            Ip4 ip4 = new Ip4();
            Udp udp = new Udp();
            int got = 0;
            while (got < FRAME_COUNT && rx.isActive()) {
                Packet p = rx.get();
                got++;
                StringBuilder sb = new StringBuilder("  frame ")
                        .append(p.frameNumber()).append(": length=").append(p.length());
                if (p.hasHeader(ip4) && p.hasHeader(udp)) {
                    sb.append(' ').append(ip4.src()).append(':').append(udp.srcPort())
                            .append(" -> ").append(ip4.dst()).append(':').append(udp.dstPort());
                }
                System.out.println(sb);
                rx.release(p);
            }

            session.shutdown();
            session.awaitTerminated(Duration.ofSeconds(5));
        }
    }
}
