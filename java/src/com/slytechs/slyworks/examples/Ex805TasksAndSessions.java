/*
 * Sly Technologies SDK - example ex805: tasks, task groups, token channel, and sessions (Java)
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

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.TaskGroup;
import com.slytechs.slyworks.core.VirtualPort;
import com.slytechs.slyworks.core.token.TokenChannel;
import com.slytechs.slyworks.core.token.TokenChannelSettings;
import com.slytechs.slyworks.core.token.TokenValue;

/**
 * Demonstrates {@link TaskExecutor}, {@link TaskGroup}, {@link TokenChannel},
 * and live session tree rendering via {@code sim.renderTree()}.
 */
public final class Ex805TasksAndSessions {

    private static final int TOKEN_KIND_PACKET = 1;
    private static final int FRAME_COUNT = 16;

    public static void main(String[] args) {
        try (SimWorks sim = SimWorks.open("tasks-and-sessions")) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel channel = sim.packetChannel("rx-0");
            TokenChannel tokens = sim.tokenChannel("packet-events", new TokenChannelSettings().capacity(64));

            try (Capture capture = sim.capture("cap", sim0)
                    .assignTo(channel)
                    .assignTo(tokens)
                    .apply();
                 TaskExecutor executor = sim.executor("worker-%d")) {

                TaskGroup tokenGroup = executor.createGroup("token-readers");
                AtomicInteger packetsSeen = new AtomicInteger();
                AtomicInteger tokensSeen = new AtomicInteger();

                executor.fork("packet-reader", channel, (task, ch) -> {
                    while (ch.isActive()) {
                        Packet p = ch.get();
                        if (p == null) {
                            break;
                        }
                        packetsSeen.incrementAndGet();

                        byte[] data = new byte[] { (byte) (p.length() & 0xff), 0, 0, 0 };
                        tokens.tryEmit(TokenValue.of(TOKEN_KIND_PACKET, 0, 0L, 0L, data));

                        ch.release(p);
                    }
                    return 0;
                });

                tokenGroup.forkToken("token-reader", tokens, (task, tc) -> {
                    while (tc.isActive()) {
                        TokenValue token = tc.get();
                        if (token.kind() == TOKEN_KIND_PACKET) {
                            tokensSeen.incrementAndGet();
                        }
                    }
                    return 0;
                });

                byte[] frame = SimFrames.udp(6000, 6001, 0, 64, 64, 10);
                for (int i = 0; i < FRAME_COUNT; i++) {
                    sim.send(sim0, frame);
                }

                System.out.print("live session hierarchy:\n" + sim.renderTree());

                sim.shutdownAfter(Duration.ofMillis(500));
                sim.awaitTerminated();

                System.out.println("\ntasks and sessions: " + packetsSeen.get() + " packets, "
                        + tokensSeen.get() + " tokens");
            }
        }
    }
}
