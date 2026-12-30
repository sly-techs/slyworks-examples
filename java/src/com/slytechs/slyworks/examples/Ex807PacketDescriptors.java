/*
 * Sly Technologies SDK - example ex807: packet descriptors, header table, and Payload (Java)
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;

import com.slytechs.slypack.common.time.Timestamp;
import com.slytechs.slypack.common.time.TimestampUnit;
import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.ProtocolId;
import com.slytechs.slypack.protocol.core.descriptor.PacketDescriptor;
import com.slytechs.slypack.protocol.core.descriptor.Type2Descriptor;
import com.slytechs.slypack.protocol.core.payload.Payload;
import com.slytechs.slypack.protocol.tcpip.ethernet.Ethernet;
import com.slytechs.slypack.protocol.tcpip.ip.Ip4;
import com.slytechs.slypack.protocol.tcpip.udp.Udp;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.PacketIterator;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Attaches a {@link Type2Descriptor} to a captured packet, records headers
 * through {@link PacketDescriptor}, binds header and {@link Payload} views,
 * rebuilds the header list, and sets TX routing fields.
 */
public final class Ex807PacketDescriptors {

    public static void main(String[] args) {
        try (SimWorks sim = new SimWorks("packet-descriptors", null, SlyWorks.VERSION)) {
            VirtualPort sim0 = sim.createVirtualPort("sim0");

            Ethernet eth = new Ethernet();
            Ip4 ip4 = new Ip4();
            Udp udp = new Udp();
            Payload trailingPayload = new Payload();
            Payload udpPayload = new Payload();
            Payload fullPayload = new Payload();

            try (PacketIterator iter = sim.packetIterator(sim0)) {
                sim.send(sim0, SimFrames.udp(6000, 6001, 7, 64, 60, 30));

                Packet p = null;
                for (Packet next : iter) {
                    p = next;
                    break;
                }
                if (p == null) {
                    System.err.println("no packet captured");
                    System.exit(1);
                }

                Type2Descriptor d2 = new Type2Descriptor();
                p.setDescriptor(d2);
                PacketDescriptor d = p.descriptor();
                d.setLength(p.length());
                d.setTimestamp(Timestamp.of(1_700_000_000_123_456_789L, TimestampUnit.EPOCH_NANO));
                System.out.println("captured " + p.length() + " bytes, timestamp " + d.timestamp().value() + " ns");

                d.clearHeaders();
                d.addHeader(ProtocolId.ETHERNET, 0, 14);
                d.addHeader(ProtocolId.IPV4, 14, 20);
                d.addHeader(ProtocolId.UDP, 34, 8);

                p.hasHeader(eth);
                p.hasHeader(trailingPayload);
                p.payload(fullPayload);

                if (p.hasHeader(ip4) && p.hasHeader(udp)) {
                    udp.payload(udpPayload);
                    System.out.printf("IPv4 %s -> %s TTL %d, UDP %d -> %d, payload %d B (trailing %d B, full %d B)%n",
                            ip4.src(), ip4.dst(), ip4.ttl(),
                            udp.srcPort(), udp.dstPort(),
                            udpPayload.length(), trailingPayload.length(), fullPayload.length());
                }

                d.clearHeaders();
                d.addHeader(ProtocolId.ETHERNET, 0, 14);
                d.addHeader(ProtocolId.IPV4, 14, 20);
                System.out.println("after rebuild: IPv4 recorded " + (p.hasHeader(ip4) ? "yes" : "no")
                        + ", UDP recorded " + (p.hasHeader(udp) ? "yes" : "no"));

                d.setTxPort(1);
                d.setTxEnabled(true);
                System.out.println("TX port " + d.txPort()
                        + ", TX enabled " + (d.isTxEnabled() ? "yes" : "no")
                        + ", TX ignore " + (d.isTxIgnore() ? "yes" : "no"));
                d.setTxIgnore(true);
                System.out.println("TX ignore set: " + (d.isTxIgnore() ? "yes" : "no"));
            }

            sim.shutdown();
            sim.awaitTerminated(Duration.ofSeconds(5));
        }
    }
}
