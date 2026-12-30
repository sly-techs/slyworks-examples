/*
 * Sly Technologies SDK - example ex811: per-packet TX port routing and tx_ignore (Java)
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

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.descriptor.DescriptorType;
import com.slytechs.slyworks.backend.sim.SimPortConfig;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.Transmit;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Transmits 25 packets from one TX channel across two SIM ports using
 * per-packet {@code PacketDescriptor.setTxPort(int)} and
 * {@code PacketDescriptor.setTxIgnore(boolean)}.
 */
public final class Ex811SimTransmitPorts {

    private static final int PORT_COUNT = 2;
    private static final int PACKET_COUNT = 25;
    private static final int PACKETS_PER_PORT = 10;
    private static final int FRAME_LENGTH = 64;

    public static void main(String[] args) {
        SimPortConfig portCfg = new SimPortConfig()
                .ringCapacity(1024)
                .recycle(SimSettings.RECYCLE_RX_QUEUE);

        try (SimWorks sim = SimWorks.open("sim-tx-ports")) {

            VirtualPort sim0 = sim.createPort("sim0", portCfg);
            VirtualPort sim1 = sim.createPort("sim1", portCfg);
            VirtualPort[] ports = new VirtualPort[] { sim0, sim1 };

            PacketChannel txCh = sim.packetChannel("tx");
            List<PacketChannel> rxChs = sim.packetChannels("rt-%6$s/rx-%2$d", PORT_COUNT);

            try (Transmit transmit = sim.transmit("tx")
                    .txPort(0)
                    .txIgnore(false)
                    .descriptorType(DescriptorType.TYPE2)
                    .queueCapacity(64)
                    .packetSize(256)
                    .assignTo(txCh)
                    .apply();
                 Capture cap0 = sim.capture("rx0", sim0).assignTo(rxChs.get(0)).apply();
                 Capture cap1 = sim.capture("rx1", sim1).assignTo(rxChs.get(1)).apply();
                 TaskExecutor executor = sim.executor("worker-%d")) {

                AtomicInteger generated = new AtomicInteger();
                AtomicInteger[] routed = new AtomicInteger[] { new AtomicInteger(), new AtomicInteger() };
                AtomicInteger ignored = new AtomicInteger();
                AtomicInteger[] captured = new AtomicInteger[] { new AtomicInteger(), new AtomicInteger() };

                executor.fork("tx-worker", txCh, (task, ch) -> {
                    for (int i = 0; i < PACKET_COUNT; i++) {
                        Packet pkt = ch.get();
                        byte[] frame = SimFrames.udp(6000, 6001, i, 64, FRAME_LENGTH, 30);
                        MemorySegment.copy(frame, 0, pkt.data(), ValueLayout.JAVA_BYTE, 0, frame.length);
                        pkt.descriptor().setLength(frame.length);

                        if (i < PACKETS_PER_PORT) {
                            pkt.descriptor().setTxPort(0);
                            routed[0].incrementAndGet();
                        } else if (i < 2 * PACKETS_PER_PORT) {
                            pkt.descriptor().setTxPort(1);
                            routed[1].incrementAndGet();
                        } else {
                            pkt.descriptor().setTxIgnore(true);
                            ignored.incrementAndGet();
                        }

                        ch.release(pkt);
                        generated.incrementAndGet();
                    }
                    sim.shutdownAfter(Duration.ofMillis(100));
                    return 0;
                });

                for (int p = 0; p < PORT_COUNT; p++) {
                    final int idx = p;
                    executor.fork("rx-worker", rxChs.get(p), (task, ch) -> {
                        while (ch.isActive()) {
                            Packet pkt = ch.get();
                            if (pkt == null) {
                                break;
                            }
                            captured[idx].incrementAndGet();
                            ch.release(pkt);
                        }
                        return 0;
                    });
                }

                sim.awaitTerminated(Duration.ofSeconds(5));

                System.out.printf("TX generated: %d (%d -> port 0, %d -> port 1, %d ignored)%n",
                        generated.get(), routed[0].get(), routed[1].get(), ignored.get());
                for (int p = 0; p < PORT_COUNT; p++) {
                    System.out.printf("RX captured on %s (%s): %d packets%n",
                            ports[p].name(), rxChs.get(p).name(), captured[p].get());
                }
            }
        }
    }
}
