/*
 * Sly Technologies SDK - example ex806: custom Processor and ProtocolChannel (Java)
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

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.VirtualPort;
import com.slytechs.slyworks.core.protocol.LayerContext;
import com.slytechs.slyworks.core.protocol.PacketProcessor;
import com.slytechs.slyworks.core.protocol.ProcessorContext;
import com.slytechs.slyworks.core.protocol.ProtocolArtifact;
import com.slytechs.slyworks.core.protocol.ProtocolChannel;
import com.slytechs.slyworks.core.protocol.ProtocolChannelSettings;
import com.slytechs.slyworks.core.protocol.ProtocolProcessor;

/**
 * Demonstrates custom {@link PacketProcessor} on a {@link PacketChannel} and
 * custom {@link ProtocolProcessor} emitting {@link ProtocolArtifact} summaries
 * on a {@link ProtocolChannel}.
 */
public final class Ex806ProtocolChannel {

    private static final int FRAME_COUNT = 4;
    private static final int KIND_SUMMARY = 0x1001;

    static final class PacketSummary extends ProtocolArtifact {
        int sequence;
        int length;

        PacketSummary() {
            super(KIND_SUMMARY);
        }
    }

    static final class CountingPacketProcessor extends PacketProcessor {
        long packetCalls;

        @Override
        public Packet processPacket(Packet packet, ProcessorContext ctx, LayerContext layer) {
            packetCalls++;
            return packet;
        }
    }

    static final class SummaryProtocolProcessor extends ProtocolProcessor {
        long protocolCalls;
        final PacketSummary[] summaries = new PacketSummary[FRAME_COUNT];

        SummaryProtocolProcessor() {
            for (int i = 0; i < FRAME_COUNT; i++) {
                summaries[i] = new PacketSummary();
            }
        }

        @Override
        public void processProtocol(ProtocolArtifact artifact, ProcessorContext ctx, LayerContext layer) {
            long idx = protocolCalls++;
            PacketSummary summary = summaries[(int) (idx % FRAME_COUNT)];
            summary.setKind(KIND_SUMMARY);
            summary.sequence = (int) (idx + 1);
            Packet p = layer.packet();
            summary.length = p != null ? p.length() : 0;
            ctx.emitArtifact(summary);
        }
    }

    private static void sendFrames(SimWorks sim, VirtualPort vp) {
        for (int i = 0; i < FRAME_COUNT; i++) {
            sim.send(vp, SimFrames.udp(6000, 6001, i, 64, 60 + i * 8, 30));
        }
    }

    public static void main(String[] args) {
        // 1. PacketChannel path: processPacket runs on each packet before get().
        try (SimWorks sim = SimWorks.open("protocol-packet-path");
             CountingPacketProcessor processor = new CountingPacketProcessor()) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel channel = sim.packetChannel("rx-0");
            try (Capture capture = sim.capture("packets", sim0)
                    .assignTo(channel)
                    .setProcessor(processor)
                    .apply()) {

                sendFrames(sim, sim0);

                System.out.println("packet channel (process_packet path):");
                int packets = 0;
                while (packets < FRAME_COUNT && channel.isActive()) {
                    Packet p = channel.get();
                    if (p == null) {
                        break;
                    }
                    packets++;
                    System.out.println("  packet " + packets + ": " + p.length() + " bytes");
                    channel.release(p);
                }
                sim.shutdown();
                sim.awaitTerminated(Duration.ofSeconds(5));
                System.out.println("  packets " + packets + ", process_packet calls " + processor.packetCalls);
            }
        }

        // 2. ProtocolChannel path: processProtocol emits custom ProtocolArtifacts.
        try (SimWorks sim = SimWorks.open("protocol-artifact-path");
             SummaryProtocolProcessor processor = new SummaryProtocolProcessor()) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            ProtocolChannel protocolChannel = sim.protocolChannel(
                    "summaries", new ProtocolChannelSettings().processor(processor));
            try (Capture capture = sim.capture("protocols", sim0)
                    .assignTo(protocolChannel)
                    .apply()) {

                sendFrames(sim, sim0);

                System.out.println("protocol channel (process_protocol path):");
                int artifacts = 0;
                while (artifacts < FRAME_COUNT && protocolChannel.isActive()) {
                    ProtocolArtifact artifact = protocolChannel.get();
                    artifacts++;
                    PacketSummary summary = (PacketSummary) artifact;
                    System.out.printf("  artifact %d: kind 0x%x, sequence %d, length %d%n",
                            artifacts, artifact.kind(), summary.sequence, summary.length);
                    protocolChannel.release(artifact);
                }
                sim.shutdown();
                sim.awaitTerminated(Duration.ofSeconds(5));
                System.out.println("  artifacts " + artifacts + ", process_protocol calls " + processor.protocolCalls);
            }
        }
    }
}
