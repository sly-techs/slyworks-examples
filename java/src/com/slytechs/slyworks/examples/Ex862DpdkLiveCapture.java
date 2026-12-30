/*
 * Sly Technologies SDK - Java example ex862: DPDK multi-port capture and dissection
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.List;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.dpdk.DpdkSettings;
import com.slytechs.slyworks.backend.dpdk.DpdkWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.Transmit;

/**
 * Captures and dissects frames on DPDK ports. Without {@code --live}, runs a
 * self-contained virtual {@code net_ring0} loopback; pass {@code --live} on a
 * DPDK-bound host to capture live hardware traffic.
 */
public final class Ex862DpdkLiveCapture {

    private static final int FRAME_COUNT = 4;
    private static final int FRAME_LENGTH = 64;

    public static void main(String[] args) {
        Tcpip.isSupported();
        boolean live = false;
        for (String a : args) {
            if ("--live".equals(a)) {
                live = true;
            }
        }

        DpdkSettings settings = new DpdkSettings();
        settings.packetDissector(true);
        if (!live) {
            settings.noHuge(true).noPci(true).noTelemetry(true).vdevs("net_ring0").txBurstSize(1);
        }

        try (DpdkWorks w = new DpdkWorks("ex862", settings, SlyWorks.VERSION)) {
            List<PortInfo> ports = w.ports();
            if (ports.isEmpty()) {
                System.out.println("ex862: no DPDK ports available");
                return;
            }
            PortInfo port = ports.get(0);
            PacketChannel rx = w.packetChannel("rx-0");
            Capture cap = w.capture("cap-0", port.name()).assignTo(rx).apply();

            if (!live) {
                PacketChannel txCh = w.packetChannel("tx-0");
                Transmit tx = w.transmit("tx-0").ports(port.name()).assignTo(txCh).apply();
                for (int i = 0; i < FRAME_COUNT; i++) {
                    byte[] frame = SimFrames.udp(5000 + i, 9000 + i, i, 64, FRAME_LENGTH, 30);
                    Packet p = txCh.get();
                    MemorySegment.copy(MemorySegment.ofArray(frame), 0, p.data(), 0, frame.length);
                    p.descriptor().setLength(frame.length);
                    txCh.release(p);
                }
            }

            Ip4 ip4 = new Ip4();
            Udp udp = new Udp();
            int got = 0;
            while (got < FRAME_COUNT && rx.isActive()) {
                Packet p = rx.get();
                got++;
                if (p.hasHeader(ip4) && p.hasHeader(udp)) {
                    System.out.println("  [port " + port.portId() + " " + port.name() + "] frame "
                            + p.frameNumber() + ": len=" + p.length()
                            + " UDP " + ip4.src() + ":" + udp.srcPort()
                            + " -> " + ip4.dst() + ":" + udp.dstPort()
                            + " ttl=" + ip4.ttl());
                } else {
                    System.out.println("  [port " + port.portId() + " " + port.name() + "] frame "
                            + p.frameNumber() + ": len=" + p.length());
                }
                rx.release(p);
            }

            w.shutdown();
            w.awaitTerminated(Duration.ofSeconds(5));
            System.out.println("ex862: captured " + got + " frames on " + port.name());
        }
    }
}
