/*
 * Sly Technologies SDK - Java example ex847: offline .pcap filter and rewrite to PcapDump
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
import java.util.concurrent.atomic.AtomicInteger;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slyworks.backend.pcap.PcapDump;
import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SessionShutdownException;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.protocol.LayerContext;
import com.slytechs.slyworks.core.protocol.PacketProcessor;
import com.slytechs.slyworks.core.protocol.ProcessorContext;

/**
 * Reads an input {@code .pcap} file through a TCP-only {@link PacketProcessor},
 * rewrites kept packets to an output {@link PcapDump}, and verifies the output file.
 */
public final class Ex847PcapOfflineToDumpRewrite {

    private static final long TS_BASE = 1_700_000_000_000_000_000L;

    static final class TcpOnlyFilter extends PacketProcessor {
        final AtomicInteger seen = new AtomicInteger();
        final AtomicInteger kept = new AtomicInteger();
        private final Tcp tcp = new Tcp();

        @Override
        public Packet processPacket(Packet packet, ProcessorContext ctx, LayerContext layer) {
            seen.incrementAndGet();
            packet.dissect();
            if (packet.hasHeader(tcp)) {
                kept.incrementAndGet();
                return packet;
            }
            return null;
        }
    }

    public static void main(String[] args) throws Exception {
        Tcpip.isSupported();
        long pid = ProcessHandle.current().pid();
        Path inPath = Path.of("/tmp/sly_java_ex847_in_" + pid + ".pcap");
        Path outPath = Path.of("/tmp/sly_java_ex847_out_" + pid + ".pcap");
        try {
            List<byte[]> frames = List.of(
                    SimFrames.tcp(41000, 8080, 16, 10, 64, 1),
                    SimFrames.udp(6000, 6001, 1, 64, 60, 30),
                    SimFrames.tcp(41001, 8080, 16, 11, 64, 2),
                    SimFrames.udp(6002, 6003, 2, 64, 68, 30),
                    SimFrames.tcp(41002, 8080, 16, 12, 64, 3));

            try (PcapDump dump = PcapDump.open(inPath, PcapDump.DLT_EN10MB, 65535)) {
                for (int i = 0; i < frames.size(); i++) {
                    byte[] f = frames.get(i);
                    dump.write(f, TS_BASE + i * 1_000_000_000L, f.length);
                }
            }

            PcapSettings settings = new PcapSettings();
            settings.packetDissector(true);
            int delivered = 0;
            int seen;
            int kept;
            try (TcpOnlyFilter filter = new TcpOnlyFilter();
                 PcapWorks pcap = new PcapWorks("pcap-rewrite", settings, SlyWorks.VERSION)) {
                int port = pcap.openOffline(inPath);
                PacketChannel ch = pcap.packetChannel("rx-filter");
                Capture cap = pcap.capture("cap-filter", port)
                        .assignTo(ch)
                        .setProcessor(filter)
                        .apply();
                try (PcapDump out = PcapDump.open(outPath, PcapDump.DLT_EN10MB, 65535)) {
                    try {
                        while (ch.isActive()) {
                            Packet p = ch.get();
                            out.write(p);
                            delivered++;
                            ch.release(p);
                        }
                    } catch (SessionShutdownException ignored) {
                    }
                    out.flush();
                }
                pcap.shutdown();
                pcap.awaitTerminated(Duration.ofSeconds(5));
                seen = filter.seen.get();
                kept = filter.kept.get();
            }

            int verified = 0;
            try (PcapWorks verify = new PcapWorks("pcap-verify", settings, SlyWorks.VERSION)) {
                int port = verify.openOffline(outPath);
                PacketChannel ch = verify.packetChannel("rx-verify");
                Capture cap = verify.capture("cap-verify", port).assignTo(ch).apply();
                try {
                    while (ch.isActive()) {
                        Packet p = ch.get();
                        verified++;
                        ch.release(p);
                    }
                } catch (SessionShutdownException ignored) {
                }
                verify.shutdown();
                verify.awaitTerminated(Duration.ofSeconds(5));
            }

            System.out.println("pcap rewrite: seen=" + seen + " kept=" + kept
                    + " delivered=" + delivered + " verified=" + verified);
        } finally {
            Files.deleteIfExists(inPath);
            Files.deleteIfExists(outPath);
        }
    }
}
