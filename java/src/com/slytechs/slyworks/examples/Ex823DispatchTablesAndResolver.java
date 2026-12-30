/*
 * Sly Technologies SDK - Java example ex823: swappable dispatch tables and dispatch resolver
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.ProtocolId;
import com.slytechs.slypack.protocol.core.stack.DispatchDecision;
import com.slytechs.slypack.protocol.core.stack.DispatchResolver;
import com.slytechs.slypack.protocol.core.stack.PortTable;
import com.slytechs.slypack.protocol.core.stack.PortTransport;
import com.slytechs.slypack.protocol.core.stack.ProtocolStack;
import com.slytechs.slypack.protocol.infra.Infra;
import com.slytechs.slypack.protocol.infra.dns.Dns;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.web.Web;
import com.slytechs.slypack.protocol.web.http.Http;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.NetScope;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Clones a {@link PortTable} to map a custom UDP port (5300) to DNS and installs a
 * per-subnet {@link DispatchResolver} on a {@link ProtocolStack}.
 */
public final class Ex823DispatchTablesAndResolver {

    private static final int CUSTOM_DNS_PORT = 5300;

    private static void runCapture(String label, ProtocolStack stack, List<byte[]> frames) {
        try (SimWorks sim = new SimWorks(label,
                (SimSettings) new SimSettings().packetDissector(true), SlyWorks.VERSION)) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel ch = sim.packetChannel("rx-0");

            Capture.Builder builder = sim.capture("cap", sim0).assignTo(ch);
            if (stack != null) {
                builder.setStack(stack);
            }
            Capture cap = builder.apply();

            for (byte[] f : frames) {
                sim.send(sim0, f);
            }

            Dns dns = new Dns();
            Http http = new Http();
            System.out.println(label + ":");
            for (int i = 0; i < frames.size(); i++) {
                Packet p = ch.get();
                System.out.println("  frame " + i
                        + ": dns=" + (p.hasHeader(dns) ? 1 : 0)
                        + " http=" + (p.hasHeader(http) ? 1 : 0));
                ch.release(p);
            }

            sim.shutdown();
            sim.awaitTerminated(Duration.ofSeconds(5));
        }
    }

    public static void main(String[] args) {
        Tcpip.isSupported();
        Infra.isSupported();
        Web.isSupported();

        System.out.println("dispatch tables and resolver:");

        byte[] dnsCustom = SimFrames.dns(49153, CUSTOM_DNS_PORT, "example.com", -1);
        Arrays.fill(dnsCustom, 42, dnsCustom.length, (byte) 0);

        List<byte[]> frames = List.of(
                dnsCustom,
                SimFrames.httpGet(),
                SimFrames.dns());

        runCapture("default-stack", null, frames);

        try (NetScope scope = new NetScope("dispatch-scope");
             PortTable subnetPorts = scope.dissectorRegistry().portTable()) {
            MemorySegment dnsHandler = subnetPorts.find(PortTransport.UDP, 53);
            subnetPorts.registerPort(PortTransport.UDP, CUSTOM_DNS_PORT, dnsHandler, ProtocolId.DNS);
            System.out.println("port table entries: " + subnetPorts.count());

            DispatchResolver resolver = ctx -> {
                if (!ctx.isValid() || ctx.ipVersion() != 4 || ctx.l3Offset() + 20 > ctx.packetLength()) {
                    return DispatchDecision.useDefault();
                }
                int b0 = ctx.data().get(ValueLayout.JAVA_BYTE, ctx.l3Offset() + 12) & 0xff;
                int b1 = ctx.data().get(ValueLayout.JAVA_BYTE, ctx.l3Offset() + 13) & 0xff;
                int b2 = ctx.data().get(ValueLayout.JAVA_BYTE, ctx.l3Offset() + 14) & 0xff;
                if (b0 == 192 && b1 == 168 && b2 == 1) {
                    return DispatchDecision.overrideWith(ProtocolId.PAYLOAD);
                }
                if (b0 == 10) {
                    return DispatchDecision.useProfile(subnetPorts);
                }
                return DispatchDecision.useDefault();
            };

            try (ProtocolStack stack = ProtocolStack.builder()
                    .enablePacketDissector(false)
                    .dispatchResolver(resolver)
                    .build()) {
                runCapture("custom-dispatch", stack, frames);
            }
        }
    }
}
