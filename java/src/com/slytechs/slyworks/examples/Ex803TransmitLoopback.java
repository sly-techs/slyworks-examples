/*
 * Sly Technologies SDK - Ex803TransmitLoopback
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
 * example ex803: transmit loopback (Java)
 */
package com.slytechs.slyworks.examples;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.header.HeaderEntry;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Opens SimWorks, attaches Capture and Transmit channels to a VirtualPort,
 * receives looped-back frames on a receiver task, and transmits UDP frames
 * by filling transmit buffers.
 */
public final class Ex803TransmitLoopback {

    private static final int FRAME_COUNT = 5;
    private static final int FRAME_LENGTH = 60;


    public static void main(String[] args) {
        try {
            /* Header objects are reusable and load the protocol dissectors, so they are created once, before frames arrive. */
            Udp udp = new Udp();

            /* 1. Open SimWorks with the packet dissector enabled and create an RX+TX VirtualPort. */
            try (SimSettings settings = new SimSettings()) {
                settings.packetDissector(true);
                try (SimWorks sim = SimWorks.open("transmit-loopback", settings)) {
                    VirtualPort sim0 = sim.createPort("sim0");

                    /* 2. Attach Capture and Transmit channels to sim0. */
                    PacketChannel rxChannel = sim.packetChannel("rx-0");
                    sim.capture("rx", sim0).assignTo(rxChannel).apply();

                    PacketChannel txChannel = sim.packetChannel("tx-0");
                    sim.transmit("tx").virtualPort(sim0).assignTo(txChannel).apply();

                    /* 3. Start the receiver task with blocking ch.get(). */
                    TaskExecutor executor = sim.executor("receiver-%d");
                    AtomicInteger received = new AtomicInteger();

                    executor.fork("receiver", rxChannel, (task, ch) -> {
                        while (ch.isActive()) {
                            Packet p;
                            try {
                                p = ch.get();
                            } catch (ForeignException e) {
                                break; /* the channel shut down */
                            }
                            int seq = received.get();
                            StringBuilder line = new StringBuilder();
                            line.append("received frame ").append(seq).append(" (").append(p.length()).append(" bytes");
                            int payloadOffset = udpPayloadOffset(p, udp);
                            if (p.hasHeader(udp) && payloadOffset >= 0 && p.length() > payloadOffset) {
                                line.append(", UDP ").append(udp.srcPort()).append(" -> ").append(udp.dstPort())
                                        .append(", sequence byte ")
                                        .append(p.data().get(ValueLayout.JAVA_BYTE, payloadOffset) & 0xff);
                            }
                            line.append(')');
                            System.out.println(line);
                            ch.release(p);
                            received.incrementAndGet();
                        }
                        return 0;
                    });

                    /* 4. Fill transmit buffers with UDP frames and release them to sim0. */
                    int sent = 0;
                    for (int i = 0; i < FRAME_COUNT; i++) {
                        byte[] frame = SimFrames.udp(6000, 6001, i, 64, FRAME_LENGTH, 30);
                        Packet tx = txChannel.get();
                        MemorySegment.copy(frame, 0, tx.data(), ValueLayout.JAVA_BYTE, 0, frame.length);
                        txChannel.setPacketLength(tx, frame.length);
                        txChannel.release(tx);
                        sent++;
                        System.out.printf("sent frame %d (%d bytes)%n", i, frame.length);
                    }

                    /* 5. Scheduled top-down shutdown cascades to capture, transmit, and executor;
                          gentle shutdown drains the frames already looped back to the receiver. */
                    sim.shutdownAfter(Duration.ofMillis(500));
                    sim.awaitTerminated(Duration.ofSeconds(5));

                    var stats = sim0.stats();
                    System.out.printf("sim0 stats: tx=%d, rx=%d%n", stats.txPackets(), stats.rxPackets());
                    System.out.printf("transmit loopback: %d sent, %d received%n", sent, received.get());
                }
            }
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }

    /** Offset of the UDP payload, or -1 when no UDP header is recorded. */
    static int udpPayloadOffset(Packet p, Udp udp) {
        HeaderEntry entry = p.findHeader(udp.protocolId(), 0);
        return entry != null ? entry.offset() + entry.length() : -1;
    }
}
