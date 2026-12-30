/*
 * Sly Technologies SDK - SimFrames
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
 *
 * sample Ethernet/IPv4/IPv6/VLAN/VXLAN/TCP/UDP/DNS/HTTP/TLS frames for the Java examples
 */
package com.slytechs.slyworks.examples;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Builds the same sample frames as the C++ {@code SimFrames} (WireFrames) builders.
 */
final class SimFrames {

    private static final byte[] DESTINATION_MAC = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    private static final byte[] SOURCE_MAC = { 0x66, 0x77, (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb };
    private static final byte[] DEFAULT_SRC_IP4 = { (byte) 192, 0, 2, 1 };
    private static final byte[] SUBNET_10_SRC = { 10, 0, 0, 1 };
    private static final byte[] SUBNET_10_DST = { 10, 0, 0, 2 };
    private static final byte[] SUBNET_192_SRC = { (byte) 192, (byte) 168, 1, 10 };
    private static final byte[] SUBNET_192_DST = { (byte) 192, (byte) 168, 1, 20 };

    private SimFrames() {
    }

    /** Builds a TCP frame, as {@code SimFrames::tcp(src_port, dst_port, payload_len, dst_last_octet, ttl, sequence)}. */
    static byte[] tcp(int srcPort, int dstPort, int payloadLength, int dstLastOctet, int ttl, int sequence) {
        byte[] payload = new byte[payloadLength];
        for (int i = 0; i < payloadLength; i++) {
            payload[i] = (byte) (sequence + i);
        }
        return tcpWithPayload(DEFAULT_SRC_IP4, new byte[] { (byte) 198, 51, 100, (byte) dstLastOctet },
                srcPort, dstPort, ttl, sequence, payload);
    }

    /**
     * Builds a UDP frame, as {@code SimFrames::udp(src_port, dst_port, sequence, ttl, frame_len, dst_last_octet)}.
     * The frame length is the total Ethernet frame length, clamped up to 42 bytes; the first payload byte is sequence.
     */
    static byte[] udp(int srcPort, int dstPort, int sequence, int ttl, int frameLength, int dstLastOctet) {
        int payloadLength = Math.max(frameLength, 42) - 42;
        byte[] payload = new byte[payloadLength];
        if (payloadLength > 0) {
            payload[0] = (byte) sequence;
        }
        return ethernetIp4(DEFAULT_SRC_IP4, new byte[] { (byte) 198, 51, 100, (byte) dstLastOctet },
                17, ttl, udpSegment(srcPort, dstPort, payload));
    }

    /** Builds Ethernet + VLAN (VID 100) + IPv4 + UDP (dst 53) + DNS query for {@code example.com}. */
    static byte[] dns() {
        return dns(49153, 53, "example.com", 100);
    }

    /** Builds Ethernet [+ optional VLAN] + IPv4 (10.0.0.1 -> 10.0.0.2) + UDP + DNS query. */
    static byte[] dns(int srcPort, int dstPort, String qname, int vlanVid) {
        ByteArrayOutputStream q = new ByteArrayOutputStream();
        putShort(q, 0x1234); // transaction id
        putShort(q, 0x0100); // standard query, RD=1
        putShort(q, 1);      // qdcount
        putShort(q, 0);
        putShort(q, 0);
        putShort(q, 0);
        for (String label : qname.split("\\.")) {
            byte[] lb = label.getBytes(StandardCharsets.US_ASCII);
            q.write(lb.length);
            q.writeBytes(lb);
        }
        q.write(0);
        putShort(q, 1); // QTYPE A
        putShort(q, 1); // QCLASS IN

        byte[] ip4 = ip4Packet(SUBNET_10_SRC, SUBNET_10_DST, 17, 64, udpSegment(srcPort, dstPort, q.toByteArray()));
        if (vlanVid >= 0 && vlanVid <= 4095) {
            return ethernetVlan(vlanVid, 0x0800, ip4);
        }
        return ethernet(0x0800, ip4);
    }

    /** Builds Ethernet + IPv4 (192.168.1.10 -> 192.168.1.20) + TCP (dst 80) + HTTP/1.1 GET request. */
    static byte[] httpGet() {
        return httpGet(50000, "example.com", "/");
    }

    /** Builds Ethernet + IPv4 + TCP (dst 80) + HTTP/1.1 GET request. */
    static byte[] httpGet(int srcPort, String host, String path) {
        String req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
        return tcpWithPayload(SUBNET_192_SRC, SUBNET_192_DST, srcPort, 80, 64, 1,
                req.getBytes(StandardCharsets.US_ASCII));
    }

    /** Builds Ethernet + IPv6 (or IPv4) + TCP (dst 443) + TLS 1.2 Handshake ClientHello record. */
    static byte[] tlsHandshake(int srcPort, boolean ipv6) {
        byte[] tls = new byte[] {
            0x16, 0x03, 0x03, 0x00, 0x08, // TLS 1.2 Handshake record, length 8
            0x01, 0x00, 0x00, 0x04,       // ClientHello, length 4
            0x03, 0x03, 0x00, 0x00
        };
        byte[] tcpSeg = tcpSegment(srcPort, 443, 1, tls);
        if (ipv6) {
            return ethernet(0x86dd, ip6Packet(6, tcpSeg));
        }
        return ethernetIp4(SUBNET_192_SRC, SUBNET_192_DST, 6, 64, tcpSeg);
    }

    /** Builds Ethernet + IPv4 + UDP (dst 4789) + VXLAN (VNI 42) + inner Eth/IPv4/UDP. */
    static byte[] vxlan() {
        byte[] inner = udp(5000, 5001, 1, 64, 46, 2);
        ByteArrayOutputStream vx = new ByteArrayOutputStream();
        vx.write(0x08); // I flag (valid VNI)
        vx.write(0);
        vx.write(0);
        vx.write(0);
        vx.write(0);
        vx.write(0);
        vx.write(42);   // VNI = 42
        vx.write(0);
        vx.writeBytes(inner);
        return ethernetIp4(SUBNET_10_SRC, SUBNET_10_DST, 17, 64, udpSegment(54321, 4789, vx.toByteArray()));
    }

    /** Builds Ethernet + VLAN (VID 100) + IPv4 + UDP. */
    static byte[] vlanUdp() {
        byte[] ip4 = ip4Packet(SUBNET_10_SRC, SUBNET_10_DST, 17, 64, udpSegment(5000, 5001, new byte[] { 1, 2, 3, 4 }));
        return ethernetVlan(100, 0x0800, ip4);
    }

    /** Builds Ethernet + IPv6 + TCP. */
    static byte[] tcp6() {
        byte[] tcpSeg = tcpSegment(50000, 443, 1, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        return ethernet(0x86dd, ip6Packet(6, tcpSeg));
    }

    /** Builds a raw IPv4 + UDP packet (for DLT_RAW). */
    static byte[] rawIp4Udp(int srcPort, int dstPort, int payloadLen) {
        return ip4Packet(SUBNET_10_SRC, SUBNET_10_DST, 17, 64, udpSegment(srcPort, dstPort, new byte[payloadLen]));
    }

    /** Builds a Linux SLL (16-byte cooked header) + IPv4 + UDP packet (for DLT_LINUX_SLL). */
    static byte[] linuxSllUdp(int srcPort, int dstPort, int payloadLen) {
        ByteArrayOutputStream sll = new ByteArrayOutputStream();
        putShort(sll, 0);      // packet type: host
        putShort(sll, 1);      // ARPHRD_ETHER
        putShort(sll, 6);      // addr len
        sll.writeBytes(SOURCE_MAC);
        putShort(sll, 0);      // padding to 8 bytes
        putShort(sll, 0x0800); // protocol: IPv4
        sll.writeBytes(rawIp4Udp(srcPort, dstPort, payloadLen));
        return sll.toByteArray();
    }

    private static byte[] tcpWithPayload(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort,
            int ttl, int seq, byte[] payload) {
        return ethernetIp4(srcIp, dstIp, 6, ttl, tcpSegment(srcPort, dstPort, seq, payload));
    }

    private static byte[] tcpSegment(int srcPort, int dstPort, int seq, byte[] payload) {
        ByteArrayOutputStream tcp = new ByteArrayOutputStream();
        putShort(tcp, srcPort);
        putShort(tcp, dstPort);
        putInt(tcp, 1 + seq);
        putInt(tcp, 1);
        tcp.write(0x50);
        tcp.write(0x18);
        putShort(tcp, 0xffff);
        putShort(tcp, 0);
        putShort(tcp, 0);
        tcp.writeBytes(payload);
        return tcp.toByteArray();
    }

    private static byte[] udpSegment(int srcPort, int dstPort, byte[] payload) {
        ByteArrayOutputStream udp = new ByteArrayOutputStream();
        putShort(udp, srcPort);
        putShort(udp, dstPort);
        putShort(udp, 8 + payload.length);
        putShort(udp, 0);
        udp.writeBytes(payload);
        return udp.toByteArray();
    }

    private static byte[] ip4Packet(byte[] srcIp, byte[] dstIp, int protocol, int ttl, byte[] payload) {
        ByteArrayOutputStream ip = new ByteArrayOutputStream();
        ip.write(0x45);
        ip.write(0);
        putShort(ip, 20 + payload.length);
        putShort(ip, 1);
        putShort(ip, 0x4000);
        ip.write(ttl != 0 ? ttl : 64);
        ip.write(protocol);
        putShort(ip, 0);
        ip.writeBytes(srcIp);
        ip.writeBytes(dstIp);
        byte[] header = ip.toByteArray();
        int checksum = checksum(header);
        header[10] = (byte) (checksum >>> 8);
        header[11] = (byte) checksum;

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(header);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    private static byte[] ip6Packet(int nextHeader, byte[] payload) {
        ByteArrayOutputStream ip6 = new ByteArrayOutputStream();
        putInt(ip6, 0x60000000);
        putShort(ip6, payload.length);
        ip6.write(nextHeader);
        ip6.write(64);
        byte[] src = new byte[16];
        src[0] = 0x20; src[1] = 0x01; src[2] = 0x0d; src[3] = (byte) 0xb8; src[15] = 1;
        byte[] dst = new byte[16];
        dst[0] = 0x20; dst[1] = 0x01; dst[2] = 0x0d; dst[3] = (byte) 0xb8; dst[15] = 2;
        ip6.writeBytes(src);
        ip6.writeBytes(dst);
        ip6.writeBytes(payload);
        return ip6.toByteArray();
    }

    private static byte[] ethernet(int etherType, byte[] payload) {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.writeBytes(DESTINATION_MAC);
        frame.writeBytes(SOURCE_MAC);
        putShort(frame, etherType);
        frame.writeBytes(payload);
        return frame.toByteArray();
    }

    private static byte[] ethernetVlan(int vid, int etherType, byte[] payload) {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.writeBytes(DESTINATION_MAC);
        frame.writeBytes(SOURCE_MAC);
        putShort(frame, 0x8100);
        putShort(frame, vid & 0x0fff);
        putShort(frame, etherType);
        frame.writeBytes(payload);
        return frame.toByteArray();
    }

    private static byte[] ethernetIp4(byte[] srcIp, byte[] dstIp, int protocol, int ttl, byte[] payload) {
        return ethernet(0x0800, ip4Packet(srcIp, dstIp, protocol, ttl, payload));
    }

    private static int checksum(byte[] header) {
        int sum = 0;
        for (int i = 0; i < header.length; i += 2) {
            sum += ((header[i] & 0xff) << 8) | (header[i + 1] & 0xff);
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xffff) + (sum >>> 16);
        }
        return ~sum & 0xffff;
    }

    private static void putShort(ByteArrayOutputStream out, int value) {
        out.write(value >>> 8);
        out.write(value);
    }

    private static void putInt(ByteArrayOutputStream out, int value) {
        out.write(value >>> 24);
        out.write(value >>> 16);
        out.write(value >>> 8);
        out.write(value);
    }
}
