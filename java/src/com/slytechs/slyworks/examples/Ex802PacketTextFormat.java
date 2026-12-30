/*
 * Sly Technologies SDK - example ex802: packet text formatting (Java)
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
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.slypack.common.text.Contexts;
import com.slytechs.slypack.common.text.Detail;
import com.slytechs.slypack.common.text.Text;
import com.slytechs.slypack.common.text.TextRenderer;
import com.slytechs.slypack.common.time.Timestamp;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.descriptor.DescriptorType;
import com.slytechs.slypack.protocol.core.tracker.FrameTiming;
import com.slytechs.slypack.protocol.core.tracker.FrameTimingTracker;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Captures three frames with TYPE2 descriptors and renders them at SUMMARY,
 * HIGH, and DEBUG detail levels using {@link TextRenderer} and
 * {@link FrameTimingTracker}.
 */
public final class Ex802PacketTextFormat {

    private static final long BASE_EPOCH_NS = 1_700_000_000_000_000_000L;

    public static void main(String[] args) {
        // Ensure TCP/IP dissector is registered before frames are dissected.
        new Ethernet();

        try (SimSettings settings = new SimSettings()) {
            settings.packetDissector(true);
            try (SimWorks sim = SimWorks.open("packet-text-format", settings)) {

            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel channel = sim.packetChannel("rx-0");

            try (Capture capture = sim.capture("cap", sim0)
                    .assignTo(channel)
                    .descriptorType(DescriptorType.TYPE2)
                    .apply();
                 TaskExecutor executor = sim.executor("render-%d");
                 TextRenderer renderer = new TextRenderer()) {
                FrameTimingTracker timingTracker = new FrameTimingTracker();

                AtomicInteger rendered = new AtomicInteger();
                Timestamp base = Timestamp.ofEpochNanos(BASE_EPOCH_NS);

                executor.fork("renderer", channel, (task, ch) -> {
                    while (ch.isActive()) {
                        Packet p = ch.get();
                        int idx = rendered.get() + 1;

                        p.descriptor().setTimestamp(base.plus(Duration.ofMillis((idx - 1L) * 10L)));
                        timingTracker.update(p);

                        if (idx == 1) {
                            { Text text = p.toText(Detail.SUMMARY);
                                System.out.print("=== frame " + idx + ", detail SUMMARY ===\n" + text);
                            }
                        } else if (idx == 2) {
                            System.out.print("\n=== frame " + idx + ", detail HIGH ===\n" + p.toString(Detail.HIGH));
                        } else {
                            FrameTiming timing = timingTracker.timing();
                            { Contexts ctx = Contexts.empty().with(timing);
                                String out = renderer.renderToString(Packet.dataEmitter(), p, Detail.DEBUG, ctx);
                                System.out.print("\n=== frame " + idx + ", detail DEBUG ===\n" + out);
                            }
                        }
                        ch.release(p);
                        rendered.incrementAndGet();
                    }
                    return 0;
                });

                sim.send(sim0, SimFrames.tcp(50000, 443, 16, 10, 64, 0));
                sim.send(sim0, SimFrames.udp(6000, 6001, 1, 64, 60, 20));
                sim.send(sim0, SimFrames.tcp(50001, 443, 16, 30, 64, 2));

                sim.shutdownAfter(Duration.ofMillis(500));
                sim.awaitTerminated();

                System.out.println("\npacket text format: " + rendered.get() + " frames rendered");
            }
            }
        }
    }
}
