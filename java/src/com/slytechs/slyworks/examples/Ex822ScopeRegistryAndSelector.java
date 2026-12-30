/*
 * Sly Technologies SDK - Java example ex822: NetScope registry and ProtocolSelector
 *
 * Copyright (c) 2026 Sly Technologies Inc
 * Author: Mark Bednarczyk
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package com.slytechs.slyworks.examples;

import java.time.Duration;

import com.slytechs.slypack.protocol.core.Packet;
import com.slytechs.slypack.protocol.core.ProtocolId;
import com.slytechs.slypack.protocol.core.descriptor.DescriptorType;
import com.slytechs.slypack.protocol.core.stack.DissectorRegistry;
import com.slytechs.slypack.protocol.core.stack.ProtocolSelector;
import com.slytechs.slypack.protocol.infra.Infra;
import com.slytechs.slypack.protocol.infra.dns.Dns;
import com.slytechs.slypack.protocol.tcpip.Tcpip;
import com.slytechs.slypack.protocol.web.Web;
import com.slytechs.slypack.protocol.web.http.Http;
import com.slytechs.slyworks.backend.sim.SimSettings;
import com.slytechs.slyworks.backend.sim.SimWorks;
import com.slytechs.slyworks.core.Capture;
import com.slytechs.slyworks.core.NetScope;
import com.slytechs.slyworks.core.PacketChannel;
import com.slytechs.slyworks.core.SlyWorks;
import com.slytechs.slyworks.core.VirtualPort;

/**
 * Configures a shared {@link NetScope} dissector registry, creates scope-unique
 * {@link ProtocolSelector}s, and captures with TYPE3 selective dissection.
 */
public final class Ex822ScopeRegistryAndSelector {

    public static void main(String[] args) {
        Tcpip.isSupported();
        Infra.isSupported();
        Web.isSupported();

        System.out.println("scope registry and selector:");
        try (NetScope scope = new NetScope("scope-registry")) {
            DissectorRegistry reg = scope.dissectorRegistry();
            System.out.println("packs registered in the scope registry: " + reg.packCount());

            scope.enableProtocol(ProtocolId.VXLAN, false);
            System.out.println("VXLAN enabled in scope: "
                    + (reg.isProtocolEnabled(ProtocolId.VXLAN) ? "yes" : "no"));
            scope.enableProtocol(ProtocolId.VXLAN, true);

            try (SimWorks sim = new SimWorks("scope-registry-sim", scope, new SimSettings(), SlyWorks.VERSION);
                 ProtocolSelector sel = scope.createSelector()
                         .select(ProtocolId.DNS)
                         .select(ProtocolId.HTTP, 1)
                         .apply();
                 ProtocolSelector sel2 = sim.createSelector()
                         .select(ProtocolId.TCP)
                         .apply()) {
                System.out.println("SimWorks shares the scope registry: "
                        + (sim.dissectorRegistry().equals(scope.dissectorRegistry()) ? "yes" : "no"));
                System.out.println("selector ids: scope=" + sel.id() + " session=" + sel2.id());

                VirtualPort sim0 = sim.createVirtualPort("sim0");
                PacketChannel ch = sim.packetChannel("rx-0");
                Capture cap = sim.capture("cap", sim0)
                        .descriptorType(DescriptorType.TYPE3)
                        .assignTo(ch)
                        .usingSelect(sel)
                        .apply();

                sim.send(sim0, SimFrames.dns());
                sim.send(sim0, SimFrames.httpGet());
                sim.send(sim0, SimFrames.tlsHandshake(50176, true));
                sim.send(sim0, SimFrames.vxlan());

                Dns dns = new Dns();
                Http http = new Http();
                String[] names = { "dns", "http", "tls", "vxlan" };
                for (int i = 0; i < names.length; i++) {
                    Packet p = ch.get();
                    System.out.println("  frame " + names[i]
                            + " dns=" + (p.hasHeader(dns) ? 1 : 0)
                            + " http=" + (p.hasHeader(http) ? 1 : 0));
                    ch.release(p);
                }

                sim.shutdown();
                sim.awaitTerminated(Duration.ofSeconds(5));
            }
        }
    }
}
