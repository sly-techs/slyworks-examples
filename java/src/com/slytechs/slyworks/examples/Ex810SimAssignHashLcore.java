/*
 * Sly Technologies SDK - example ex810: Assign rules, HashPolicy, and lcore pinning (Java)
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
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.filter.PacketFilter;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slyworks.backend.sim.SimPortConfig;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.VirtualPort;
import com.slytechs.slyworks.core.hash.Assign;
import com.slytechs.slyworks.core.hash.HashAlgorithm;
import com.slytechs.slyworks.core.hash.HashPolicy;
import com.slytechs.slyworks.core.hash.HashRule;
import com.slytechs.slyworks.core.hash.HashType;

/**
 * Distributes 160 bidirectional TCP flows across 4 channels using a symmetric
 * 5-tuple Toeplitz {@link HashPolicy} and routes non-TCP frames to a 5th
 * channel via {@link Assign} rules with worker lcore pinning.
 */
public final class Ex810SimAssignHashLcore {

    private static final int CHANNEL_COUNT = 5;
    private static final int TCP_CHANNEL_COUNT = 4;
    private static final int FLOWS_PER_CHANNEL = 40;
    private static final int TCP_FLOW_COUNT = FLOWS_PER_CHANNEL * TCP_CHANNEL_COUNT;
    private static final int UDP_FRAME_COUNT = 5;
    private static final int FIRST_LCORE = 1;

    private static final int IPV4_HEADER = 14;
    private static final int IPV4_CHECKSUM = IPV4_HEADER + 10;
    private static final int TCP_HEADER = IPV4_HEADER + 20;

    private static int read16(byte[] frame, int offset) {
        return ((frame[offset] & 0xFF) << 8) | (frame[offset + 1] & 0xFF);
    }

    private static void write16(byte[] frame, int offset, int value) {
        frame[offset] = (byte) ((value >>> 8) & 0xFF);
        frame[offset + 1] = (byte) (value & 0xFF);
    }

    private static int finishChecksum(int sum) {
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (~sum) & 0xFFFF;
    }

    private static void updateIpv4Checksum(byte[] frame) {
        write16(frame, IPV4_CHECKSUM, 0);
        int sum = 0;
        for (int i = 0; i < 20; i += 2) {
            sum += read16(frame, IPV4_HEADER + i);
        }
        write16(frame, IPV4_CHECKSUM, finishChecksum(sum));
    }

    private static void updateTcpChecksum(byte[] frame) {
        int tcpChecksum = TCP_HEADER + 16;
        write16(frame, tcpChecksum, 0);
        int tcpLen = frame.length - TCP_HEADER;
        int sum = 0;
        for (int i = 0; i < 8; i += 2) {
            sum += read16(frame, IPV4_HEADER + 12 + i);
        }
        sum += 6;
        sum += tcpLen;
        for (int i = 0; i + 1 < tcpLen; i += 2) {
            sum += read16(frame, TCP_HEADER + i);
        }
        if ((tcpLen & 1) != 0) {
            sum += (frame[frame.length - 1] & 0xFF) << 8;
        }
        write16(frame, tcpChecksum, finishChecksum(sum));
    }

    private static byte[] tcpFrame(int srcPort, int dstPort, int clientGroup, int clientHost,
                                   boolean reverse, int sequence) {
        byte[] frame = SimFrames.tcp(srcPort, dstPort, 64, 10, 64, sequence);
        int client = reverse ? IPV4_HEADER + 16 : IPV4_HEADER + 12;
        frame[client + 2] = (byte) clientGroup;
        frame[client + 3] = (byte) clientHost;
        updateIpv4Checksum(frame);
        updateTcpChecksum(frame);
        return frame;
    }

    public static void main(String[] args) {
        new Ethernet();

        SimSettings settings = new SimSettings();
        settings.mode(SimSettings.MODE_LOOPBACK);
        settings.descriptorType(SimSettings.DESC_TYPE2);
        settings.packetDissector(true);
        SimPortConfig portCfg = new SimPortConfig()
                .rxQueueCount(CHANNEL_COUNT)
                .ringCapacity(1024)
                .recycle(SimSettings.RECYCLE_RX_QUEUE);

        try (SimWorks sim = SimWorks.open("sim-assign-hash", settings);
             PacketFilter tcpOnly = PacketFilter.of().ip4().tcp()) {

            VirtualPort sim0 = sim.createPort("sim0", portCfg);
            List<PacketChannel> channels = sim.packetChannels("rt-%6$s/grp-%3$d/ch-%2$d", CHANNEL_COUNT);

            HashPolicy policy = new HashPolicy()
                    .addRule(new HashRule()
                            .type(HashType.FIVE_TUPLE_SORTED)
                            .priority(0)
                            .algorithm(HashAlgorithm.TOEPLITZ)
                            .layer3(HashType.L3_IP)
                            .layer4(HashType.L4_TCP | HashType.L4_UDP))
                    .addRule(new HashRule()
                            .type(HashType.TWO_TUPLE_SORTED)
                            .priority(1)
                            .layer3(HashType.L3_IP));

            try (Capture cap = sim.capture("sim-dist", sim0)
                    .lcoreRange(FIRST_LCORE, FIRST_LCORE + CHANNEL_COUNT - 1)
                    .assign(new Assign()
                            .priority(0)
                            .filter(tcpOnly)
                            .to(channels.subList(0, TCP_CHANNEL_COUNT))
                            .hashPolicy(policy)
                            .color(1)
                            .tag("tcp-flows"))
                    .assign(new Assign()
                            .priority(1)
                            .matchAll()
                            .to(channels.get(4))
                            .color(2)
                            .tag("non-tcp"))
                    .apply();
                 TaskExecutor executor = sim.executor("worker-%d")) {

                AtomicLong[] counts = new AtomicLong[CHANNEL_COUNT];
                for (int q = 0; q < CHANNEL_COUNT; q++) {
                    counts[q] = new AtomicLong();
                    final int idx = q;
                    executor.fork("rx-worker", channels.get(q), (task, ch) -> {
                        while (ch.isActive()) {
                            Packet p = ch.get();
                            if (p == null) {
                                break;
                            }
                            counts[idx].incrementAndGet();
                            ch.release(p);
                        }
                        return 0;
                    });
                }

                for (int i = 0; i < TCP_FLOW_COUNT; i++) {
                    int clientPort = 40000 + i;
                    int clientGroup = 2 + i / 250;
                    int clientHost = 1 + i % 250;
                    sim.send(sim0, tcpFrame(clientPort, 443, clientGroup, clientHost, false, i));
                    sim.send(sim0, tcpFrame(443, clientPort, clientGroup, clientHost, true, i));
                }

                for (int i = 0; i < UDP_FRAME_COUNT; i++) {
                    sim.send(sim0, SimFrames.udp(6000 + i, 53, i, 64, 60, 10));
                }

                sim.shutdownAfter(Duration.ofMillis(500));
                sim.awaitTerminated(Duration.ofSeconds(5));

                long total = 0;
                for (int q = 0; q < CHANNEL_COUNT; q++) {
                    long n = counts[q].get();
                    total += n;
                    System.out.println(channels.get(q).name() + " (lcore " + (FIRST_LCORE + q) + "): "
                            + n + " packets");
                }
                System.out.println("total: " + total + " packets");
            }
        }
    }
}
