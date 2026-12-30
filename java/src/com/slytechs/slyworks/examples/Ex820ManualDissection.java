/*
 * Sly Technologies SDK - Java example ex820: manual on-demand packet dissection
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;

import com.slytechs.slypack.common.text.Detail;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.descriptor.DescriptorType;
import com.slytechs.slypack.protocol.core.descriptor.Type2Descriptor;
import com.slytechs.slypack.protocol.core.stack.DissectorRegistry;
import com.slytechs.slypack.protocol.core.stack.PacketDissector;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slypack.protocol.tcpip.tcp.Tcp;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Captures raw TYPE1 packets with the packet dissector disabled, attaches a
 * TYPE2 descriptor on demand, and runs the registered {@code tcpip} dissector.
 */
public final class Ex820ManualDissection {

    private static final int FRAME_COUNT = 2;

    public static void main(String[] args) {
        Tcpip.protocolTcpipRegisterDissectors();

        try (SimWorks sim = new SimWorks("manual-dissection",
                (SimSettings) new SimSettings().packetDissector(false), SlyWorks.VERSION)) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");
            PacketChannel channel = sim.packetChannel("rx-0");
            Capture capture = sim.capture("cap", sim0)
                    .assignTo(channel)
                    .descriptorType(DescriptorType.TYPE1)
                    .apply();

            PacketDissector dissector = DissectorRegistry.findByName("tcpip");
            if (!dissector.isValid()) {
                System.err.println("tcpip PacketDissector not found");
                System.exit(1);
            }

            sim.send(sim0, SimFrames.udp(5000, 53, 18, 60, 43, 64));
            sim.send(sim0, SimFrames.tcp(44000, 443, 16, 2, 64, 2));

            Ethernet eth = new Ethernet();
            Udp udp = new Udp();
            Tcp tcp = new Tcp();
            Type2Descriptor d2 = new Type2Descriptor();
            int count = 0;

            while (count < FRAME_COUNT && channel.isActive()) {
                Packet p = channel.get();
                count++;

                System.out.println("#" + count + ": descriptor TYPE"
                        + (p.descriptor().type() == DescriptorType.TYPE1 ? 1 : 2)
                        + ", Ethernet recorded before dissection: "
                        + (p.hasHeader(eth) ? "yes" : "no"));

                p.setDescriptor(d2);
                p.descriptor().setLength(p.length());
                dissector.dissect(p);

                if (p.hasHeader(udp)) {
                    System.out.println("    UDP destination port " + udp.dstPort());
                } else if (p.hasHeader(tcp)) {
                    System.out.println("    TCP destination port " + tcp.dstPort());
                }

                System.out.println("    " + p.toText(Detail.SUMMARY));
                channel.release(p);
            }

            sim.shutdown();
            sim.awaitTerminated(Duration.ofSeconds(5));
            System.out.println("manual dissection: " + count + " frames");
        }
    }
}
