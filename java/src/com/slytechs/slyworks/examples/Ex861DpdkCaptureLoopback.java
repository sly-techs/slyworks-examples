/*
 * Sly Technologies SDK - Java example ex861: DPDK virtual net_ring0 loopback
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
import com.slytechs.slyworks.backend.dpdk.DpdkSettings;
import com.slytechs.slyworks.backend.dpdk.DpdkWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.Transmit;

/**
 * Transmits and recaptures four UDP frames through a DPDK {@code net_ring0}
 * software loopback device.
 */
public final class Ex861DpdkCaptureLoopback {

    private static final int FRAME_COUNT = 4;
    private static final int FRAME_LENGTH = 60;

    public static void main(String[] args) {
        DpdkSettings settings = new DpdkSettings()
                .noHuge(true)
                .noPci(true)
                .noTelemetry(true)
                .vdevs("net_ring0")
                .txBurstSize(1);

        try (DpdkWorks w = new DpdkWorks("ex861", settings, SlyWorks.VERSION)) {
            PacketChannel rx = w.packetChannel("rx");
            Capture cap = w.capture("cap", "net_ring0").assignTo(rx).apply();
            PacketChannel txCh = w.packetChannel("tx");
            Transmit tx = w.transmit("tx").ports("net_ring0").assignTo(txCh).apply();

            for (int i = 0; i < FRAME_COUNT; i++) {
                byte[] frame = SimFrames.udp(5000, 9000 + i, i, 64, FRAME_LENGTH, 30);
                Packet p = txCh.get();
                MemorySegment.copy(MemorySegment.ofArray(frame), 0, p.data(), 0, frame.length);
                p.descriptor().setLength(frame.length);
                txCh.release(p);
            }

            int received = 0;
            while (received < FRAME_COUNT && rx.isActive()) {
                Packet p = rx.get();
                received++;
                System.out.println("  rx #" + received + ": len=" + p.length());
                rx.release(p);
            }

            w.shutdown();
            w.awaitTerminated(Duration.ofSeconds(5));
            System.out.println("ex861: looped back " + received + " frames on net_ring0");
        }
    }
}
