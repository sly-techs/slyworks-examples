/*
 * Sly Technologies SDK - Java example ex841: offline .pcap capture and descriptors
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

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.descriptor.PacketDescriptor;
import com.slytechs.slyworks.backend.pcap.PcapDump;
import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SessionShutdownException;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Writes a deterministic temporary {@code .pcap} file and reads it back through
 * an offline {@link PcapWorks} port until clean EOF.
 */
public final class Ex841PcapOfflineCapture {

    private static final int FRAME_COUNT = 4;
    private static final long TS_BASE = 1_700_000_000_000_000_000L;

    public static void main(String[] args) throws Exception {
        Path path = Path.of("/tmp/sly_java_ex841_" + ProcessHandle.current().pid() + ".pcap");
        try {
            try (PcapDump dump = PcapDump.open(path, PcapDump.DLT_EN10MB, 65535)) {
                for (int i = 0; i < FRAME_COUNT; i++) {
                    byte[] frame = SimFrames.udp(6000 + i, 6001, i, 64, 60, 30);
                    int wire = (i == FRAME_COUNT - 1) ? frame.length + 40 : frame.length;
                    dump.write(frame, TS_BASE + i * 1_000_000_000L + 123L, wire);
                }
            }

            try (PcapWorks pcap = new PcapWorks("pcap-offline-capture", new PcapSettings(), SlyWorks.VERSION)) {
                int port = pcap.openOffline(path);
                PacketChannel ch = pcap.packetChannel("rx-offline");
                Capture cap = pcap.capture("cap-offline", port).assignTo(ch).apply();

                int got = 0;
                boolean eofSeen = false;
                try {
                    while (ch.isActive()) {
                        Packet pkt = ch.get();
                        PacketDescriptor d = pkt.descriptor();
                        if (got < FRAME_COUNT) {
                            System.out.println("  #" + (got + 1)
                                    + " sly[type=" + d.type()
                                    + " ts=" + d.timestamp().value()
                                    + " cap=" + d.length()
                                    + " wire=" + d.wireLength() + "]");
                        }
                        ch.release(pkt);
                        got++;
                    }
                } catch (SessionShutdownException ignored) {
                    eofSeen = true;
                }

                pcap.shutdown();
                pcap.awaitTerminated(Duration.ofSeconds(5));
                System.out.println("pcap offline capture: " + got + " packets (EOF=" + (eofSeen ? 1 : 0) + ")");
            }
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
