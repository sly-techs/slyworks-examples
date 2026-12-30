/*
 * Sly Technologies SDK - Java example ex843: live libpcap capture to PcapDump
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slyworks.backend.pcap.PcapDump;
import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.PortFilter;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SessionShutdownException;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Captures live packets from a selected libpcap interface for up to 2 seconds
 * or {@code maxPackets} frames and writes them to a {@code .pcap} dump file.
 */
public final class Ex843PcapLiveToDump {

    private static final String DEFAULT_OUT_PATH = "/tmp/sly_live_capture.pcap";
    private static final int DEFAULT_MAX_PACKETS = 10;

    public static void main(String[] args) {
        String ifaceArg = args.length > 0 ? args[0] : null;
        Path outPath = Path.of(args.length > 1 ? args[1] : DEFAULT_OUT_PATH);
        int maxPackets = args.length > 2 ? Integer.parseInt(args[2]) : DEFAULT_MAX_PACKETS;

        try (PcapWorks pcap = new PcapWorks("pcap-live-to-dump", new PcapSettings(), SlyWorks.VERSION)) {
            PortFilter filter = new PortFilter().linkState(PortFilter.LINK_UP);
            if (ifaceArg != null && !ifaceArg.isEmpty()) {
                filter.matchIfPresent(ifaceArg);
            }
            List<PortInfo> candidates = pcap.ports(filter);
            if (candidates.isEmpty()) {
                candidates = pcap.ports();
            }
            if (candidates.isEmpty()) {
                System.out.println("no libpcap capture devices found on this host");
                return;
            }
            PortInfo chosen = candidates.get(0);
            System.out.println("live capture on '" + chosen.name() + "' (port " + chosen.portId()
                    + "), up to " + maxPackets + " packet(s) or 2 seconds");

            PacketChannel ch = pcap.packetChannel("rx-live");
            Capture cap = pcap.capture("cap-live", chosen.portId()).assignTo(ch).apply();

            int dlt = PcapDump.dltFromL2Type(chosen.l2Type());
            if (dlt < 0) {
                dlt = PcapDump.DLT_EN10MB;
            }
            try (PcapDump dump = PcapDump.open(outPath, dlt, 65535)) {
                pcap.shutdownAfter(Duration.ofSeconds(2));
                int got = 0;
                try {
                    while (got < maxPackets && ch.isActive()) {
                        Packet pkt = ch.get();
                        dump.write(pkt);
                        ch.release(pkt);
                        got++;
                    }
                } catch (SessionShutdownException ignored) {
                }

                pcap.shutdown();
                pcap.awaitTerminated(Duration.ofSeconds(5));
                dump.flush();
                System.out.println("pcap live to dump: " + dump.packetCount() + " packet(s), "
                        + dump.byteCount() + " byte(s) written to " + outPath);
            }
        }
    }
}
