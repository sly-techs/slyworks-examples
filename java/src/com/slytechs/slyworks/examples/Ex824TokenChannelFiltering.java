/*
 * Sly Technologies SDK - Java example ex824: three-level TokenChannel filtering
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.slytechs.slypack.protocol.core.PackId;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.ProtocolId;
import com.slytechs.slypack.protocol.core.TokenMask;
import com.slytechs.slypack.protocol.core.stack.ProtocolStack;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.Task;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.VirtualPort;
import com.slytechs.slyworks.core.token.TokenChannel;
import com.slytechs.slyworks.core.token.TokenChannelSettings;
import com.slytechs.slyworks.core.token.TokenValue;

/**
 * Demonstrates channel-, operation-, and endpoint-level protocol token filtering
 * across three concurrent {@link TokenChannel} reader tasks.
 */
public final class Ex824TokenChannelFiltering {

    private static final int FRAME_COUNT = 3;

    private static final class EndpointStats {
        final String name;
        final AtomicReference<TokenChannel> endpoint = new AtomicReference<>();
        final AtomicInteger ethernet = new AtomicInteger();
        final AtomicInteger vlan = new AtomicInteger();
        final AtomicInteger ipv4 = new AtomicInteger();
        final AtomicInteger ipv6 = new AtomicInteger();
        final AtomicInteger tcp = new AtomicInteger();
        final AtomicInteger udp = new AtomicInteger();
        final AtomicInteger other = new AtomicInteger();

        EndpointStats(String name) {
            this.name = name;
        }
    }

    private static void endpointReader(EndpointStats st, Task task, TokenChannel ep) {
        st.endpoint.set(ep);
        if ("vlan-monitor".equals(st.name)) {
            ep.enableProtocol(ProtocolId.VLAN);
        } else if ("ipv6-monitor".equals(st.name)) {
            ep.enableProtocol(ProtocolId.IPV4, false);
            ep.enableProtocol(ProtocolId.IPV6);
            ep.disableProtocol(ProtocolId.UDP);
        }

        while (task.isActive() && ep.isActive()) {
            TokenValue tok = ep.get();
            if (!tok.isProtocol()) {
                continue;
            }
            int kind = tok.kind();
            if (kind == ProtocolId.ETHERNET) {
                st.ethernet.incrementAndGet();
            } else if (kind == ProtocolId.VLAN) {
                st.vlan.incrementAndGet();
            } else if (kind == ProtocolId.IPV4) {
                st.ipv4.incrementAndGet();
            } else if (kind == ProtocolId.IPV6) {
                st.ipv6.incrementAndGet();
            } else if (kind == ProtocolId.TCP) {
                st.tcp.incrementAndGet();
            } else if (kind == ProtocolId.UDP) {
                st.udp.incrementAndGet();
            } else {
                st.other.incrementAndGet();
            }
        }
    }

    public static void main(String[] args) throws InterruptedException {
        Tcpip.isSupported();
        System.out.println("token channel filtering:");

        try (SimWorks sim = new SimWorks("token-filtering",
                (SimSettings) new SimSettings().packetDissector(true), SlyWorks.VERSION);
             ProtocolStack stack = ProtocolStack.builder().build()) {
            TokenChannelSettings settings = new TokenChannelSettings()
                    .enableTokens(PackId.TCPIP, TokenMask.protocolTokenMask(ProtocolId.ETHERNET)
                            | TokenMask.protocolTokenMask(ProtocolId.IPV4)
                            | TokenMask.protocolTokenMask(ProtocolId.IPV6))
                    .enableTokens(PackId.TCPIP, TokenMask.protocolTokenMask(ProtocolId.TCP)
                            | TokenMask.protocolTokenMask(ProtocolId.UDP));
            TokenChannel tokens = sim.tokenChannel("tokens", settings);
            tokens.start();

            EndpointStats[] eps = {
                new EndpointStats("default"),
                new EndpointStats("vlan-monitor"),
                new EndpointStats("ipv6-monitor")
            };
            TaskExecutor exec = sim.executor("readers");
            for (EndpointStats st : eps) {
                exec.forkToken(st.name, tokens, (task, ep) -> {
                    endpointReader(st, task, ep);
                    return 0;
                });
            }
            for (int i = 0; i < 200 && (eps[0].endpoint.get() == null
                    || eps[1].endpoint.get() == null
                    || eps[2].endpoint.get() == null); i++) {
                Thread.sleep(1);
            }

            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel ch = sim.packetChannel("rx-0");

            Capture cap = sim.capture("cap", sim0)
                    .assignTo(ch)
                    .assignTo(tokens)
                    .setStack(stack)
                    .disableProtocol(ProtocolId.VLAN)
                    .apply();

            System.out.printf("production mask (tcpip pack): 0x%x%n",
                    tokens.effectiveTokens(PackId.TCPIP));

            sim.send(sim0, SimFrames.vlanUdp());
            sim.send(sim0, SimFrames.tcp(1234, 80, 8, 2, 64, 'H'));
            sim.send(sim0, SimFrames.tcp6());

            for (int i = 0; i < FRAME_COUNT; i++) {
                Packet p = ch.get();
                ch.release(p);
            }

            Thread.sleep(300);

            sim.shutdown();
            sim.awaitTerminated(Duration.ofSeconds(5));

            for (EndpointStats st : eps) {
                TokenChannel ep = st.endpoint.get();
                if (ep != null) {
                    System.out.printf("  endpoint %d %-13s ethernet=%d vlan=%d ipv4=%d ipv6=%d tcp=%d udp=%d other=%d filtered=%d%n",
                            ep.endpointIndex(), st.name, st.ethernet.get(), st.vlan.get(),
                            st.ipv4.get(), st.ipv6.get(), st.tcp.get(), st.udp.get(),
                            st.other.get(), ep.filtered());
                }
            }
        }
    }
}
