/*
 * Sly Technologies SDK - Java example ex845: offline DLT override, PacketFilter, and BPF
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.filter.PacketFilter;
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

/**
 * Demonstrates offline DLT auto-detection, explicit DLT override, portable
 * {@link PacketFilter}, and native per-capture BPF filtering via {@link PcapWorks#OPTION_BPF_FILTER}.
 */
public final class Ex845PcapOfflineBpfAndDlt {

    private static final long TS_BASE = 1_700_000_000_000_000_000L;

    private record Counts(int packets, int tcp, int udp) {}

    private static Counts readOffline(PcapWorks pcap, int port, String label,
            String bpf, PacketFilter filter) {
        int packets = 0;
        int tcpCount = 0;
        int udpCount = 0;
        PacketChannel ch = pcap.packetChannel("rx-" + label);
        Tcp tcp = new Tcp();
        Udp udp = new Udp();
        try (ProtocolStack stack = ProtocolStack.builder().build()) {
            Capture.Builder cb = pcap.capture("cap-" + label, port)
                    .assignTo(ch)
                    .setStack(stack);
            if (filter != null) {
                cb.filter(filter);
            }
            if (bpf != null) {
                cb.backendOption(PcapWorks.OPTION_BPF_FILTER, (bpf + "\0").getBytes(StandardCharsets.UTF_8));
            }
            Capture cap = cb.apply();
            try {
                while (ch.isActive()) {
                    Packet p = ch.get();
                    boolean hasTcp = p.hasHeader(tcp);
                    boolean hasUdp = p.hasHeader(udp);
                    if (hasTcp) tcpCount++;
                    if (hasUdp) udpCount++;
                    System.out.println("  " + label + " #" + (packets + 1) + " " + p.length() + " B  "
                            + (hasTcp ? "TCP" : (hasUdp ? "UDP" : "other")));
                    ch.release(p);
                    packets++;
                    if (packets == 5) {
                        break;
                    }
                }
            } catch (SessionShutdownException ignored) {
            }
        }
        return new Counts(packets, tcpCount, udpCount);
    }

    public static void main(String[] args) throws Exception {
        Tcpip.isSupported();
        Path path = Path.of("/tmp/sly_java_ex845_" + ProcessHandle.current().pid() + ".pcap");
        try {
            List<byte[]> frames = List.of(
                    SimFrames.tcp(41000, 8080, 16, 10, 64, 1),
                    SimFrames.udp(6000, 6001, 1, 64, 60, 30),
                    SimFrames.tcp(41001, 8080, 16, 11, 64, 2),
                    SimFrames.udp(6002, 6003, 2, 64, 68, 30),
                    SimFrames.tcp(41002, 8080, 16, 12, 64, 3));

            try (PcapDump dump = PcapDump.open(path, PcapDump.DLT_EN10MB, 65535)) {
                for (int i = 0; i < frames.size(); i++) {
                    byte[] f = frames.get(i);
                    dump.write(f, TS_BASE + i * 1_000_000_000L, f.length);
                }
            }

            PcapSettings settings = new PcapSettings();
            settings.packetDissector(true);
            Counts a;
            Counts o;
            try (PcapWorks pcap = new PcapWorks("pcap-bpf-dlt", settings, SlyWorks.VERSION)) {
                int pAuto = pcap.openOffline(path);
                a = readOffline(pcap, pAuto, "auto", null, null);
                int pOvr = pcap.openOffline(path, PcapDump.DLT_EN10MB);
                o = readOffline(pcap, pOvr, "override", null, null);
                pcap.shutdown();
                pcap.awaitTerminated(Duration.ofSeconds(5));
            }

            Counts f;
            try (PcapWorks fltPcap = new PcapWorks("pcap-filter", settings, SlyWorks.VERSION);
                 PacketFilter tcpFilter = PacketFilter.of().ip4().tcp()) {
                int pFlt = fltPcap.openOffline(path);
                System.out.println("packet filter: bpf \"" + tcpFilter.toBpf() + "\"");
                f = readOffline(fltPcap, pFlt, "filter-tcp", null, tcpFilter);
                fltPcap.shutdown();
                fltPcap.awaitTerminated(Duration.ofSeconds(5));
            }

            Counts b;
            try (PcapWorks bpfPcap = new PcapWorks("pcap-bpf", settings, SlyWorks.VERSION)) {
                int pBpf = bpfPcap.openOffline(path);
                b = readOffline(bpfPcap, pBpf, "bpf-tcp", "tcp", null);
                bpfPcap.shutdown();
                bpfPcap.awaitTerminated(Duration.ofSeconds(5));
            }

            System.out.println("pcap offline bpf and dlt: auto " + a.packets()
                    + " (tcp=" + a.tcp() + " udp=" + a.udp()
                    + "), override " + o.packets() + " (tcp=" + o.tcp() + " udp=" + o.udp()
                    + "), filter ip4().tcp() " + f.packets() + " (tcp=" + f.tcp() + " udp=" + f.udp()
                    + "), bpf \"tcp\" " + b.packets() + " (tcp=" + b.tcp() + " udp=" + b.udp() + ")");
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
