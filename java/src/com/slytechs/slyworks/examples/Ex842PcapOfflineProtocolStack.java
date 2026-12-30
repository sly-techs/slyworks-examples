/*
 * Sly Technologies SDK - Java example ex842: offline .pcap with ProtocolStack and TokenChannel
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.slypack.protocol.core.PackId;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.ProtocolId;
import com.slytechs.slypack.protocol.core.TokenMask;
import com.slytechs.slypack.protocol.core.stack.ProtocolStack;
import com.slytechs.slypack.protocol.infra.Infra;
import com.slytechs.slypack.protocol.infra.dns.Dns;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slypack.protocol.web.Web;
import com.slytechs.slypack.protocol.web.http.Http;
import com.slytechs.slypack.protocol.web.tls.Tls;
import com.slytechs.slyworks.backend.pcap.PcapDump;
import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SessionShutdownException;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.token.TokenChannel;
import com.slytechs.slyworks.core.token.TokenChannelSettings;
import com.slytechs.slyworks.core.token.TokenValue;

/**
 * Replays TCP, DNS, HTTP, and TLS frames from a temporary {@code .pcap} file
 * through a {@link ProtocolStack} into both a {@link PacketChannel} and a {@link TokenChannel}.
 */
public final class Ex842PcapOfflineProtocolStack {

    private static final long TS_BASE = 1_700_000_000_000_000_000L;

    public static void main(String[] args) throws Exception {
        Tcpip.isSupported();
        Infra.isSupported();
        Web.isSupported();

        Path path = Path.of("/tmp/sly_java_ex842_" + ProcessHandle.current().pid() + ".pcap");
        try {
            List<byte[]> frames = List.of(
                    SimFrames.tcp(41000, 8080, 16, 10, 64, 1),
                    SimFrames.dns(49153, 53, "example.com", -1),
                    SimFrames.httpGet(50000, "example.com", "/index.html"),
                    SimFrames.tlsHandshake(50176, false));

            try (PcapDump dump = PcapDump.open(path, PcapDump.DLT_EN10MB, 65535)) {
                for (int i = 0; i < frames.size(); i++) {
                    byte[] f = frames.get(i);
                    dump.write(f, TS_BASE + i * 1_000_000_000L, f.length);
                }
            }

            PcapSettings settings = new PcapSettings();
            settings.packetDissector(true);
            try (PcapWorks pcap = new PcapWorks("pcap-offline-stack", settings, SlyWorks.VERSION);
                 ProtocolStack stack = ProtocolStack.builder().build()) {
                int port = pcap.openOffline(path);

                TokenChannelSettings ts = new TokenChannelSettings()
                        .enableTokens(PackId.TCPIP, TokenMask.protocolTokenMask(ProtocolId.ETHERNET)
                                | TokenMask.protocolTokenMask(ProtocolId.IPV4))
                        .enableTokens(PackId.TCPIP, TokenMask.protocolTokenMask(ProtocolId.TCP)
                                | TokenMask.protocolTokenMask(ProtocolId.UDP));
                TokenChannel tokens = pcap.tokenChannel("tokens", ts);
                tokens.start();

                AtomicInteger tokEth = new AtomicInteger();
                AtomicInteger tokIp4 = new AtomicInteger();
                AtomicInteger tokTcp = new AtomicInteger();
                AtomicInteger tokUdp = new AtomicInteger();
                AtomicBoolean ready = new AtomicBoolean();

                TaskExecutor exec = pcap.executor("token-exec");
                exec.forkToken("token-reader", tokens, (task, ep) -> {
                    ready.set(true);
                    while (task.isActive() && ep.isActive()) {
                        TokenValue tv = ep.get();
                        if (!tv.isProtocol()) {
                            continue;
                        }
                        int k = tv.kind();
                        if (k == ProtocolId.ETHERNET) {
                            tokEth.incrementAndGet();
                        } else if (k == ProtocolId.IPV4) {
                            tokIp4.incrementAndGet();
                        } else if (k == ProtocolId.TCP) {
                            tokTcp.incrementAndGet();
                        } else if (k == ProtocolId.UDP) {
                            tokUdp.incrementAndGet();
                        }
                    }
                    return 0;
                });
                for (int i = 0; i < 200 && !ready.get(); i++) {
                    Thread.sleep(1);
                }

                PacketChannel ch = pcap.packetChannel("rx-stack");
                Capture cap = pcap.capture("cap-stack", port)
                        .assignTo(ch)
                        .assignTo(tokens)
                        .setStack(stack)
                        .apply();

                Ethernet eth = new Ethernet();
                Ip4 ip4 = new Ip4();
                Tcp tcp = new Tcp();
                Udp udp = new Udp();
                Dns dns = new Dns();
                Http http = new Http();
                Tls tls = new Tls();
                int got = 0;
                try {
                    while (ch.isActive()) {
                        Packet p = ch.get();
                        got++;
                        StringBuilder sb = new StringBuilder("  #").append(got).append(':');
                        if (p.hasHeader(eth)) sb.append(" Eth");
                        if (p.hasHeader(ip4)) sb.append(" IPv4");
                        if (p.hasHeader(tcp)) sb.append(" TCP");
                        if (p.hasHeader(udp)) sb.append(" UDP");
                        if (p.hasHeader(dns)) sb.append(" DNS");
                        if (p.hasHeader(http)) sb.append(" HTTP");
                        if (p.hasHeader(tls)) sb.append(" TLS");
                        System.out.println(sb);
                        ch.release(p);
                    }
                } catch (SessionShutdownException ignored) {
                }

                Thread.sleep(200);
                pcap.shutdown();
                pcap.awaitTerminated(Duration.ofSeconds(5));
                System.out.println("pcap offline stack: " + got + " packets, tokens (eth=" + tokEth.get()
                        + " ipv4=" + tokIp4.get() + " tcp=" + tokTcp.get() + " udp=" + tokUdp.get() + ")");
            }
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
