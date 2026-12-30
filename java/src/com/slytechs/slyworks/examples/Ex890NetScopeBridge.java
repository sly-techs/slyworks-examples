/*
 * Sly Technologies SDK - Java example ex890: NetScope bridge across DpdkWorks and SimWorks
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.dpdk.DpdkSettings;
import com.slytechs.slyworks.backend.dpdk.DpdkWorks;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.Forward;
import com.slytechs.slyworks.core.NetScope;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.Transmit;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Bridges {@link DpdkWorks} and {@link SimWorks} inside one shared {@link NetScope}
 * using scope-owned {@link VirtualPort}s and a shared {@link TaskExecutor}:
 * {@code DpdkWorks Transmit -> vport0 -> SimWorks Forward -> vport1 -> DpdkWorks Capture}.
 */
public final class Ex890NetScopeBridge {

    private static final int FRAME_COUNT = 4;
    private static final int FRAME_LENGTH = 60;

    public static void main(String[] args) throws InterruptedException {
        Tcpip.isSupported();

        DpdkSettings dpdkSettings = new DpdkSettings()
                .noHuge(true)
                .noPci(true)
                .noTelemetry(true);
        dpdkSettings.packetDissector(true);

        try (NetScope scope = new NetScope("net-scope-bridge");
             DpdkWorks dpdk = new DpdkWorks("dpdk-bridge", scope, dpdkSettings, SlyWorks.VERSION);
             SimWorks sim = new SimWorks("sim-bridge", scope, new SimSettings(), SlyWorks.VERSION)) {
            VirtualPort vport0 = scope.createVirtualPort("vport0");
            VirtualPort vport1 = scope.createVirtualPort("vport1");
            System.out.println("net scope bridge: " + scope.virtualPortCount() + " virtual ports");

            PacketChannel txChannel = dpdk.packetChannel("dpdk-tx");
            Transmit transmit = dpdk.transmit("tx").virtualPort(vport0).assignTo(txChannel).apply();

            PacketChannel fwdChannel = sim.packetChannel("sim-fwd");
            Forward forward = sim.forward("fwd")
                    .rxVirtualPort(vport0)
                    .txVirtualPort(vport1)
                    .assignTo(fwdChannel)
                    .apply();

            PacketChannel rxChannel = dpdk.packetChannel("dpdk-rx");
            Capture capture = dpdk.capture("cap", vport1).assignTo(rxChannel).apply();

            TaskExecutor executor = scope.executor("bridge-%d");
            AtomicInteger forwarded = new AtomicInteger();
            AtomicInteger received = new AtomicInteger();

            executor.fork("sim-stamper", fwdChannel, (task, ch) -> {
                while (ch.isActive()) {
                    Packet p = ch.get();
                    int seq = forwarded.getAndIncrement();
                    byte[] frame = SimFrames.udp(6000, 6001, seq, 64, FRAME_LENGTH, 30);
                    MemorySegment.copy(MemorySegment.ofArray(frame), 0, p.data(), 0, frame.length);
                    p.descriptor().setLength(frame.length);
                    ch.release(p);
                }
                return 0;
            });

            executor.fork("dpdk-reader", rxChannel, (task, ch) -> {
                Ip4 ip4 = new Ip4();
                Udp udp = new Udp();
                while (ch.isActive()) {
                    Packet p = ch.get();
                    int idx = received.incrementAndGet();
                    if (p.hasHeader(ip4) && p.hasHeader(udp)) {
                        System.out.println("  rx #" + idx + ": len=" + p.length()
                                + " UDP " + udp.srcPort() + " -> " + udp.dstPort());
                    } else {
                        System.out.println("  rx #" + idx + ": len=" + p.length());
                    }
                    ch.release(p);
                }
                return 0;
            });

            for (int i = 0; i < FRAME_COUNT; i++) {
                Packet p = txChannel.get();
                p.descriptor().setLength(FRAME_LENGTH);
                txChannel.release(p);
            }

            for (int i = 0; i < 500 && received.get() < FRAME_COUNT; i++) {
                Thread.sleep(10);
            }

            scope.shutdown();
            scope.awaitTerminated(Duration.ofSeconds(5));
            System.out.println("net scope bridge: forwarded=" + forwarded.get()
                    + " received=" + received.get());
        }
    }
}
