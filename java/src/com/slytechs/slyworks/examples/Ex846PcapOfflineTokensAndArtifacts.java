/*
 * Sly Technologies SDK - Java example ex846: offline .pcap with PacketChannel, ProtocolChannel, and TokenChannel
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
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.pcap.PcapDump;
import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SessionShutdownException;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.TaskExecutor;
import com.slytechs.slyworks.core.protocol.LayerContext;
import com.slytechs.slyworks.core.protocol.ProcessorContext;
import com.slytechs.slyworks.core.protocol.ProtocolArtifact;
import com.slytechs.slyworks.core.protocol.ProtocolChannel;
import com.slytechs.slyworks.core.protocol.ProtocolChannelSettings;
import com.slytechs.slyworks.core.protocol.ProtocolProcessor;
import com.slytechs.slyworks.core.token.TokenChannel;
import com.slytechs.slyworks.core.token.TokenChannelSettings;
import com.slytechs.slyworks.core.token.TokenValue;

/**
 * Fans out an offline {@code .pcap} capture simultaneously into a {@link PacketChannel},
 * a {@link ProtocolChannel} backed by a custom {@link ProtocolProcessor}, and a {@link TokenChannel}.
 */
public final class Ex846PcapOfflineTokensAndArtifacts {

    private static final int FRAME_COUNT = 4;
    private static final int KIND_FRAME_INFO = 0x1001;
    private static final long TS_BASE = 1_700_000_000_000_000_000L;

    static final class FrameInfo extends ProtocolArtifact {
        int sequence;
        int length;
        FrameInfo() { super(KIND_FRAME_INFO); }
    }

    static final class FrameSummaryProcessor extends ProtocolProcessor {
        final AtomicInteger calls = new AtomicInteger();
        final AtomicInteger tcpPackets = new AtomicInteger();
        final AtomicInteger udpPackets = new AtomicInteger();
        private final FrameInfo[] pool = new FrameInfo[FRAME_COUNT];
        private final Tcp tcp = new Tcp();
        private final Udp udp = new Udp();

        FrameSummaryProcessor() {
            for (int i = 0; i < FRAME_COUNT; i++) {
                pool[i] = new FrameInfo();
            }
        }

        @Override
        public void processProtocol(ProtocolArtifact artifact, ProcessorContext ctx, LayerContext layer) {
            int seq = calls.incrementAndGet();
            Packet p = layer.packet();
            if (p != null) {
                if (p.hasHeader(tcp)) {
                    tcpPackets.incrementAndGet();
                }
                if (p.hasHeader(udp)) {
                    udpPackets.incrementAndGet();
                }
            }
            FrameInfo info = pool[(seq - 1) % FRAME_COUNT];
            info.setKind(KIND_FRAME_INFO);
            info.sequence = seq;
            info.length = p != null ? p.length() : 0;
            ctx.emitArtifact(info);
        }
    }

    public static void main(String[] args) throws Exception {
        Tcpip.isSupported();
        Path path = Path.of("/tmp/sly_java_ex846_" + ProcessHandle.current().pid() + ".pcap");
        try {
            List<byte[]> frames = List.of(
                    SimFrames.tcp(41000, 8080, 16, 10, 64, 1),
                    SimFrames.udp(6000, 6001, 1, 64, 60, 30),
                    SimFrames.tcp(41001, 8080, 24, 11, 64, 2),
                    SimFrames.udp(6002, 6003, 2, 64, 68, 30));

            try (PcapDump dump = PcapDump.open(path, PcapDump.DLT_EN10MB, 65535)) {
                for (int i = 0; i < frames.size(); i++) {
                    byte[] f = frames.get(i);
                    dump.write(f, TS_BASE + i * 1_000_000_000L, f.length);
                }
            }

            PcapSettings settings = new PcapSettings();
            settings.packetDissector(true);
            try (PcapWorks pcap = new PcapWorks("pcap-offline-fanout", settings, SlyWorks.VERSION);
                 ProtocolStack stack = ProtocolStack.builder().build();
                 FrameSummaryProcessor processor = new FrameSummaryProcessor()) {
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
                        if (!tv.isProtocol()) continue;
                        int k = tv.kind();
                        if (k == ProtocolId.ETHERNET) tokEth.incrementAndGet();
                        else if (k == ProtocolId.IPV4) tokIp4.incrementAndGet();
                        else if (k == ProtocolId.TCP) tokTcp.incrementAndGet();
                        else if (k == ProtocolId.UDP) tokUdp.incrementAndGet();
                    }
                    return 0;
                });
                for (int i = 0; i < 200 && !ready.get(); i++) {
                    Thread.sleep(1);
                }

                PacketChannel packets = pcap.packetChannel("rx-packets");
                ProtocolChannel artifacts = pcap.protocolChannel("rx-artifacts",
                        new ProtocolChannelSettings().processor(processor));

                Capture cap = pcap.capture("cap-fanout", port)
                        .assignTo(packets)
                        .assignTo(artifacts)
                        .assignTo(tokens)
                        .setStack(stack)
                        .apply();

                int nArtifacts = 0;
                try {
                    while (nArtifacts < FRAME_COUNT && artifacts.isActive()) {
                        FrameInfo info = (FrameInfo) artifacts.get();
                        nArtifacts++;
                        System.out.println("  artifact #" + nArtifacts + " sequence "
                                + info.sequence + " length " + info.length);
                        artifacts.release(info);
                    }
                } catch (SessionShutdownException ignored) {
                }

                int nPackets = 0;
                try {
                    while (nPackets < FRAME_COUNT && packets.isActive()) {
                        Packet pkt = packets.get();
                        nPackets++;
                        packets.release(pkt);
                    }
                } catch (SessionShutdownException ignored) {
                }

                Thread.sleep(200);
                pcap.shutdown();
                pcap.awaitTerminated(Duration.ofSeconds(5));

                System.out.println("pcap offline tokens and artifacts: packets " + processor.calls.get()
                        + " (tcp=" + processor.tcpPackets.get() + " udp=" + processor.udpPackets.get()
                        + "), artifacts " + nArtifacts + ", tokens (eth=" + tokEth.get()
                        + " ipv4=" + tokIp4.get() + " tcp=" + tokTcp.get() + " udp=" + tokUdp.get() + ")");
            }
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
