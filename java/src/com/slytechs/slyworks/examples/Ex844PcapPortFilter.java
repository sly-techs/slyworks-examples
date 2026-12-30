/*
 * Sly Technologies SDK - Java example ex844: PortFilter queries on PcapWorks
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;
import java.util.List;

import com.slytechs.slyworks.backend.pcap.PcapSettings;
import com.slytechs.slyworks.backend.pcap.PcapWorks;
import com.slytechs.slyworks.core.PortFilter;
import com.slytechs.slyworks.core.PortInfo;
import com.slytechs.slyworks.core.SlyWorks;

/**
 * Lists libpcap ports and queries them with {@link PortFilter} predicates.
 */
public final class Ex844PcapPortFilter {

    private static void printPorts(String label, List<PortInfo> ports) {
        StringBuilder sb = new StringBuilder(String.format("%-36s %d port(s)", label, ports.size()));
        for (PortInfo p : ports) {
            sb.append(' ').append(p.name());
        }
        System.out.println(sb);
    }

    public static void main(String[] args) {
        try (PcapWorks pcap = new PcapWorks("pcap-port-filter", new PcapSettings(), SlyWorks.VERSION)) {
            List<PortInfo> ports = pcap.ports();
            System.out.println("pcap ports: " + ports.size());
            for (PortInfo p : ports) {
                System.out.printf("  port %d %-16s l2=%d %s%s mac=%s%n",
                        p.portId(), p.name(), p.l2Type(),
                        p.isLinkUp() ? "up" : "down",
                        p.isLoopback() ? " loopback" : "",
                        p.hasMacAddress() ? p.macAddress().orElseThrow() : "-");
            }

            printPorts("all()", pcap.ports());
            printPorts("linkState(LINK_UP)", pcap.ports(new PortFilter().linkState(PortFilter.LINK_UP)));
            printPorts("loopback", pcap.ports(new PortFilter().flags(PortInfo.FLAG_LOOPBACK, PortInfo.FLAG_LOOPBACK)));
            printPorts("not loopback", pcap.ports(new PortFilter().flags(PortInfo.FLAG_LOOPBACK, 0)));
            printPorts("matching(\"lo\")", pcap.ports(PortFilter.matching("lo")));

            pcap.shutdown();
            pcap.awaitTerminated(Duration.ofSeconds(5));
        }
    }
}
