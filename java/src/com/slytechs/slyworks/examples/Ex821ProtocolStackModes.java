/*
 * Sly Technologies SDK - Java example ex821: protocol stack dissection modes
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.descriptor.DescriptorType;
import com.slytechs.slypack.protocol.core.stack.DissectorRegistry;
import com.slytechs.slypack.protocol.core.stack.ProtocolStack;
import com.slytechs.slypack.protocol.infra.Infra;
import com.slytechs.slypack.protocol.infra.dns.Dns;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slypack.protocol.tcpip.ethernet.Vlan;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.ip.Ip6;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slypack.protocol.tcpip.vxlan.Vxlan;
import com.slytechs.slypack.protocol.web.Web;
import com.slytechs.slypack.protocol.web.http.Http;
import com.slytechs.slypack.protocol.web.tls.Tls;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.Forward;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.VirtualPort;
import com.slytechs.slyworks.core.protocol.LayerContext;
import com.slytechs.slyworks.core.protocol.PacketProcessor;
import com.slytechs.slyworks.core.protocol.ProcessorContext;

/**
 * Demonstrates the four packet-dissection modes on both {@link Capture} and {@link Forward}:
 * {@code setStack(fast=false)}, {@code setStack(fast=true)}, {@code setDissector(tcpip)},
 * and {@code setProcessor(custom)}.
 */
public final class Ex821ProtocolStackModes {

    private static final int FRAME_COUNT = 4;

    private static void printHeaders(int index, Packet p,
            Ethernet eth, Vlan vlan, Ip4 ip4, Ip6 ip6, Tcp tcp, Udp udp,
            Dns dns, Http http, Tls tls, Vxlan vxlan) {
        StringBuilder sb = new StringBuilder("    frame ").append(index).append(':');
        if (p.hasHeader(eth)) {
            sb.append(" Ethernet");
        }
        if (p.hasHeader(vlan)) {
            sb.append(" VLAN(vid=").append(vlan.vid()).append(')');
        }
        if (p.hasHeader(ip4)) {
            sb.append(" IPv4");
        }
        if (p.hasHeader(ip6)) {
            sb.append(" IPv6");
        }
        if (p.hasHeader(tcp)) {
            sb.append(" TCP");
        }
        if (p.hasHeader(udp)) {
            sb.append(" UDP");
        }
        if (p.hasHeader(dns)) {
            sb.append(" DNS(txid=0x").append(Integer.toHexString(dns.transactionId())).append(')');
        }
        if (p.hasHeader(http)) {
            sb.append(" HTTP(").append(http.messageKind() == 1 ? "request" : "response").append(')');
        }
        if (p.hasHeader(tls)) {
            sb.append(" TLS(content_type=").append(tls.contentType()).append(')');
        }
        if (p.hasHeader(vxlan)) {
            sb.append(" VXLAN(vni=").append(vxlan.vni()).append(')');
        }
        System.out.println(sb);
    }

    private static void sendAll(SimWorks sim, VirtualPort vp) {
        sim.send(vp, SimFrames.dns());
        sim.send(vp, SimFrames.httpGet());
        sim.send(vp, SimFrames.tlsHandshake(50176, true));
        sim.send(vp, SimFrames.vxlan());
    }

    private static void runCaptureMode(int mode, String label,
            Ethernet eth, Vlan vlan, Ip4 ip4, Ip6 ip6, Tcp tcp, Udp udp,
            Dns dns, Http http, Tls tls, Vxlan vxlan) {
        AtomicInteger seen = new AtomicInteger();
        PacketProcessor customProc = new PacketProcessor() {
            @Override
            public Packet processPacket(Packet pkt, ProcessorContext pctx, LayerContext lctx) {
                seen.incrementAndGet();
                pkt.dissect();
                return pkt;
            }
        };

        try (customProc; SimWorks sim = new SimWorks("stack-modes-cap", new SimSettings(), SlyWorks.VERSION)) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel ch = sim.packetChannel("rx-0");

            Capture.Builder builder = sim.capture("cap", sim0)
                    .descriptorType(DescriptorType.TYPE2)
                    .assignTo(ch);
            ProtocolStack stack = null;
            if (mode == 0) {
                stack = ProtocolStack.builder().enablePacketDissector(false).build();
                builder.setStack(stack);
            } else if (mode == 1) {
                stack = ProtocolStack.builder().enablePacketDissector(true).build();
                builder.setStack(stack);
            } else if (mode == 2) {
                builder.setDissector(DissectorRegistry.findByName("tcpip"));
            } else {
                builder.setProcessor(customProc);
            }
            Capture cap = builder.apply();

            System.out.println("  capture " + label + ":");
            sendAll(sim, sim0);
            int count = 0;
            while (count < FRAME_COUNT && ch.isActive()) {
                Packet p = ch.get();
                printHeaders(count, p, eth, vlan, ip4, ip6, tcp, udp, dns, http, tls, vxlan);
                ch.release(p);
                count++;
            }
            if (mode == 3) {
                System.out.println("    custom processor saw " + seen.get() + " packets");
            }

            sim.shutdown();
            sim.awaitTerminated(Duration.ofSeconds(5));
            if (stack != null) {
                stack.close();
            }
        }
    }

    private static void runForwardMode(int mode, String label,
            Ethernet eth, Vlan vlan, Ip4 ip4, Ip6 ip6, Tcp tcp, Udp udp,
            Dns dns, Http http, Tls tls, Vxlan vxlan) {
        AtomicInteger seen = new AtomicInteger();
        PacketProcessor customProc = new PacketProcessor() {
            @Override
            public Packet processPacket(Packet pkt, ProcessorContext pctx, LayerContext lctx) {
                seen.incrementAndGet();
                pkt.dissect();
                return pkt;
            }
        };

        try (customProc; SimWorks sim = new SimWorks("stack-modes-fwd", new SimSettings(), SlyWorks.VERSION)) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            VirtualPort sim1 = sim.createVirtualPort("sim1");
            PacketChannel fwdCh = sim.packetChannel("fwd-0");
            PacketChannel rxCh = sim.packetChannel("rx-1");

            Forward.Builder builder = sim.forward("fwd")
                    .rxVirtualPort(sim0)
                    .txVirtualPort(sim1)
                    .assignTo(fwdCh);
            ProtocolStack stack = null;
            if (mode == 0) {
                stack = ProtocolStack.builder().enablePacketDissector(false).build();
                builder.setStack(stack);
            } else if (mode == 1) {
                stack = ProtocolStack.builder().enablePacketDissector(true).build();
                builder.setStack(stack);
            } else if (mode == 2) {
                builder.setDissector(DissectorRegistry.findByName("tcpip"));
            } else {
                builder.setProcessor(customProc);
            }
            Forward fwd = builder.apply();
            Capture sink = sim.capture("sink", sim1).assignTo(rxCh).apply();

            System.out.println("  forward " + label + ":");
            sendAll(sim, sim0);
            int count = 0;
            int rxCount = 0;
            while (count < FRAME_COUNT && fwdCh.isActive()) {
                Packet p = fwdCh.get();
                printHeaders(count, p, eth, vlan, ip4, ip6, tcp, udp, dns, http, tls, vxlan);
                fwdCh.release(p);
                count++;
            }
            while (rxCount < FRAME_COUNT && rxCh.isActive()) {
                Packet p = rxCh.get();
                rxCh.release(p);
                rxCount++;
            }
            System.out.println("    " + count + " frames forwarded, " + rxCount + " frames arrived on sim1");
            if (mode == 3) {
                System.out.println("    custom processor saw " + seen.get() + " packets");
            }

            sim.shutdown();
            sim.awaitTerminated(Duration.ofSeconds(5));
            if (stack != null) {
                stack.close();
            }
        }
    }

    public static void main(String[] args) {
        Tcpip.isSupported();
        Infra.isSupported();
        Web.isSupported();

        String[] labels = {
            "setStack(fast=false)",
            "setStack(fast=true)",
            "setDissector(tcpip)",
            "setProcessor(custom)"
        };

        Ethernet eth = new Ethernet();
        Vlan vlan = new Vlan();
        Ip4 ip4 = new Ip4();
        Ip6 ip6 = new Ip6();
        Tcp tcp = new Tcp();
        Udp udp = new Udp();
        Dns dns = new Dns();
        Http http = new Http();
        Tls tls = new Tls();
        Vxlan vxlan = new Vxlan();

        System.out.println("protocol stack modes:");
        for (int m = 0; m < labels.length; m++) {
            runCaptureMode(m, labels[m], eth, vlan, ip4, ip6, tcp, udp, dns, http, tls, vxlan);
            runForwardMode(m, labels[m], eth, vlan, ip4, ip6, tcp, udp, dns, http, tls, vxlan);
        }
    }
}
