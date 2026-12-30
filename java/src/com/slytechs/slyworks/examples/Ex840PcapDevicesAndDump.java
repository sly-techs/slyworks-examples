/*
 * Sly Technologies SDK - Java example ex840: libpcap devices and PcapDump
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

import com.slytechs.slyworks.backend.pcap.PcapDump;
import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Enumerates host libpcap devices through {@link PcapWorks} and writes
 * synthetic Ethernet frames into a temporary {@code .pcap} file via {@link PcapDump}.
 */
public final class Ex840PcapDevicesAndDump {

    public static void main(String[] args) throws Exception {
        Path path = Path.of("/tmp/sly_java_ex840_" + ProcessHandle.current().pid() + ".pcap");
        try (PcapWorks pcap = new PcapWorks("pcap-devices-dump", new PcapSettings(), SlyWorks.VERSION)) {
            List<PortInfo> ports = pcap.ports();
            System.out.println("pcap backend '" + pcap.backendName() + "': " + ports.size() + " host device(s)");
            for (int i = 0; i < ports.size() && i < 8; i++) {
                PortInfo p = ports.get(i);
                System.out.printf("  port[%d] name='%s' flags=0x%x mac=%s%n",
                        i, p.name(), p.flags(),
                        p.hasMacAddress() ? p.macAddress().orElseThrow() : "-");
            }

            List<byte[]> frames = List.of(
                    SimFrames.tcp(40000, 443, 16, 10, 64, 1),
                    SimFrames.udp(5000, 5001, 2, 64, 60, 20),
                    SimFrames.dns(49153, 53, "example.com", -1),
                    SimFrames.httpGet(50000, "example.com", "/"));

            try (PcapDump dump = PcapDump.open(path, PcapDump.DLT_EN10MB, 65535)) {
                long tsBase = 1_700_000_000_000_000_000L;
                for (int i = 0; i < frames.size(); i++) {
                    byte[] f = frames.get(i);
                    dump.write(f, tsBase + i * 1_000_000_000L, f.length);
                }
                dump.flush();
                System.out.println("pcap dump: " + dump.packetCount() + " packets, "
                        + dump.byteCount() + " bytes written");
            }

            pcap.shutdown();
            pcap.awaitTerminated(Duration.ofSeconds(5));
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
