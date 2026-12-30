/*
 * Sly Technologies SDK - Ex804Forward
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
 * example ex804: forward (Java)
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.foreign.ForeignException;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.payload.Payload;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Forwards frames from VirtualPort sim0 to sim1, decrements the IPv4 TTL in
 * the forwarder task, and reads the forwarded frames from the sim1 capture channel.
 */
public final class Ex804Forward {

    private static final int FRAME_COUNT = 4;
    private static final int FRAME_LENGTH = 60;

    public static void main(String[] args) {
        try {
            /* Header objects are reusable and load the protocol dissectors, so they are created once, before frames are sent. */
            Ip4 forwardIp4 = new Ip4();
            Ip4 ip4 = new Ip4();
            Udp udp = new Udp();
            Payload payload = new Payload();

            /* 1. Open SimWorks with the packet dissector enabled and create input/output VirtualPorts. */
            try (SimSettings settings = new SimSettings()) {
                settings.packetDissector(true);
                try (SimWorks sim = SimWorks.open("forward", settings)) {
                    VirtualPort inPort = sim.createPort("sim0");
                    VirtualPort outPort = sim.createPort("sim1");

                    /* 2. Forward sim0 -> sim1, and capture sim1 to see the forwarded frames. */
                    PacketChannel fwdChannel = sim.packetChannel("fwd-0");
                    sim.forward("fwd").rxVirtualPort(inPort).txVirtualPort(outPort).assignTo(fwdChannel).apply();

                    PacketChannel outChannel = sim.packetChannel("out-1");
                    sim.capture("out", outPort).assignTo(outChannel).apply();

                    /* 3. Run the forwarder task, which decrements the IPv4 TTL in place. */
                    TaskExecutor executor = sim.executor("forwarder-%d");
                    AtomicInteger forwarded = new AtomicInteger();

                    executor.fork("forwarder", fwdChannel, (task, ch) -> {
                        while (ch.isActive()) {
                            Packet p;
                            try {
                                p = ch.get();
                            } catch (ForeignException e) {
                                break; /* the channel shut down */
                            }
                            if (p.hasHeader(forwardIp4) && forwardIp4.ttl() > 0) {
                                forwardIp4.setTtl(forwardIp4.ttl() - 1);
                            }
                            forwarded.incrementAndGet();
                            ch.release(p);
                        }
                        return 0;
                    });

                    /* 4. Send UDP frames into sim0 and read the forwarded frames from sim1. */
                    for (int i = 0; i < FRAME_COUNT; i++) {
                        sim.send(inPort, SimFrames.udp(6000, 6001, i, 64, FRAME_LENGTH, 30));
                    }

                    int received = 0;
                    for (int i = 0; i < FRAME_COUNT; i++) {
                        Optional<Packet> got = outChannel.tryGet(Duration.ofSeconds(1));
                        if (got.isEmpty()) {
                            System.err.println("no forwarded frame on sim1");
                            break;
                        }
                        Packet p = got.get();
                        received++;
                        if (p.hasHeader(ip4) && p.hasHeader(udp)) {
                            udp.payload(payload);
                            StringBuilder line = new StringBuilder();
                            line.append("forwarded frame ").append(received).append(": ").append(p.length())
                                    .append(" bytes, ttl=").append(ip4.ttl()).append(", UDP ")
                                    .append(udp.srcPort()).append(" -> ").append(udp.dstPort());
                            if (payload.length() > 0) {
                                line.append(", sequence byte ")
                                        .append(payload.data().get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0) & 0xff);
                            }
                            System.out.println(line);
                        }
                        outChannel.release(p);
                    }

                    /* 5. Schedule top-down shutdown and wait for the runtime to terminate. */
                    sim.shutdownAfter(Duration.ofMillis(50));
                    sim.awaitTerminated(Duration.ofSeconds(5));

                    var inStats = inPort.stats();
                    var outStats = outPort.stats();
                    System.out.printf("sim0: rx=%d; sim1: tx=%d, rx=%d%n",
                            inStats.rxPackets(), outStats.txPackets(), outStats.rxPackets());
                    System.out.printf("forward: %d forwarded, %d received on sim1%n", forwarded.get(), received);
                }
            }
        } catch (ForeignException e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }
}
