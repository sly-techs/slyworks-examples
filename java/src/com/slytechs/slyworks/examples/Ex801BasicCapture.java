/*
 * Sly Technologies SDK - Ex801BasicCapture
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
 * example ex801: basic packet capture (Java)
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.header.HeaderEntry;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.PacketIterator;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Opens SimWorks with the packet dissector enabled, creates a VirtualPort, sends
 * sample Ethernet/IPv4/TCP frames into it, and reads them on the calling
 * thread with a PacketIterator. Each frame is dissected and its Ethernet,
 * IPv4, TCP, and payload fields are printed.
 */
public final class Ex801BasicCapture {

    private static final int FRAME_COUNT = 4;

    public static void main(String[] args) {
        try {
            /* Header objects are reusable and load the protocol dissectors, so they are created before frames are sent. */
            Ethernet eth = new Ethernet();
            Ip4 ip4 = new Ip4();
            Tcp tcp = new Tcp();

            /* 1. Open SimWorks with the packet dissector enabled and create a VirtualPort. */
            try (SimSettings settings = new SimSettings()) {
                settings.packetDissector(true);
                try (SimWorks sim = SimWorks.open("basic-capture", settings)) {
                    VirtualPort sim0 = sim.createPort("sim0");

                    /* 2. Open a PacketIterator directly on VirtualPort sim0 and send sample frames. */
                    System.out.printf("basic capture on backend '%s'%n", sim.backendName());
                    int count = 0;
                    long bytes = 0;
                    try (PacketIterator iter = sim.packetIterator(sim0)) {
                        for (int i = 0; i < FRAME_COUNT; i++) {
                            sim.send(sim0, SimFrames.tcp(40000 + i, 443, 16, 10 + i, 64, i));
                        }

                        for (Packet p : iter) {
                            count++;
                            bytes += p.length();

                            if (p.hasHeader(eth) && p.hasHeader(ip4) && p.hasHeader(tcp)) {
                                System.out.printf("#%d %d bytes  %s -> %s  %s:%d -> %s:%d  ttl=%d payload=%d B%n",
                                        count, p.length(), eth.src(), eth.dst(),
                                        ip4.src(), tcp.srcPort(), ip4.dst(), tcp.dstPort(),
                                        ip4.ttl(), payloadLength(p));
                            }
                            if (count == FRAME_COUNT) {
                                break;
                            }
                        }
                    }

                    /* 4. Shut SimWorks down and report the port counters. */
                    sim.shutdown();
                    sim.awaitTerminated(Duration.ofSeconds(5));

                    System.out.printf("basic capture: %d packets, %d bytes (rx=%d)%n",
                            count, bytes, sim0.stats().rxPackets());
                }
            }
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }

    /**
     * Length of the bytes that follow the last recorded header. The Java bindings
     * have no Payload header view, so the payload length is taken from the
     * recorded headers instead.
     */
    private static int payloadLength(Packet p) {
        int end = 0;
        for (HeaderEntry h : p.headers()) {
            end = Math.max(end, h.offset() + h.length());
        }
        return Math.max(0, p.length() - end);
    }
}
