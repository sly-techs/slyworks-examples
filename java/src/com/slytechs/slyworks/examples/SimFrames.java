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
 * sample Ethernet/IPv4/TCP and Ethernet/IPv4/UDP frames for the Java examples
 */
package com.slytechs.slyworks.examples;

import java.io.ByteArrayOutputStream;

/**
 * Builds the same sample frames as the C++ {@code SimFrames} (WireFrames)
 * builders: Ethernet II / IPv4 / TCP frames of 54 + payload length bytes, and
 * Ethernet II / IPv4 / UDP frames of a given total frame length.
 */
final class SimFrames {

    private static final byte[] DESTINATION_MAC = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    private static final byte[] SOURCE_MAC = { 0x66, 0x77, (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb };

    private SimFrames() {
    }

    /** Builds a TCP frame, as {@code SimFrames::tcp(src_port, dst_port, payload_len, dst_last_octet, ttl, sequence)}. */
    static byte[] tcp(int srcPort, int dstPort, int payloadLength, int dstLastOctet, int ttl, int sequence) {
        ByteArrayOutputStream tcp = new ByteArrayOutputStream();
        putShort(tcp, srcPort);
        putShort(tcp, dstPort);
        putInt(tcp, 1 + sequence);
        putInt(tcp, 1);
        tcp.write(0x50);
        tcp.write(0x18);
        putShort(tcp, 0xffff);
        putShort(tcp, 0);
        putShort(tcp, 0);
        for (int i = 0; i < payloadLength; i++) {
            tcp.write(sequence + i);
        }
        return ethernetIp4(6, dstLastOctet, ttl, tcp.toByteArray());
    }

    /**
     * Builds a UDP frame, as {@code SimFrames::udp(src_port, dst_port, sequence, ttl, frame_len, dst_last_octet)}.
     * The frame length is the total Ethernet frame length, clamped up to 42 bytes; the first payload byte is sequence.
     */
    static byte[] udp(int srcPort, int dstPort, int sequence, int ttl, int frameLength, int dstLastOctet) {
        int payloadLength = Math.max(frameLength, 42) - 42;
        ByteArrayOutputStream udp = new ByteArrayOutputStream();
        putShort(udp, srcPort);
        putShort(udp, dstPort);
        putShort(udp, 8 + payloadLength);
        putShort(udp, 0);
        if (payloadLength > 0) {
            udp.write(sequence);
        }
        for (int i = 1; i < payloadLength; i++) {
            udp.write(0);
        }
        return ethernetIp4(17, dstLastOctet, ttl, udp.toByteArray());
    }

    private static byte[] ethernetIp4(int protocol, int dstLastOctet, int ttl, byte[] payload) {
        ByteArrayOutputStream ip = new ByteArrayOutputStream();
        ip.write(0x45);
        ip.write(0);
        putShort(ip, 20 + payload.length);
        putShort(ip, 1);
        putShort(ip, 0x4000);
        ip.write(ttl != 0 ? ttl : 64);
        ip.write(protocol);
        putShort(ip, 0);
        ip.writeBytes(new byte[] { (byte) 192, 0, 2, 1 });
        ip.writeBytes(new byte[] { (byte) 198, 51, 100, (byte) dstLastOctet });
        byte[] header = ip.toByteArray();
        int checksum = checksum(header);
        header[10] = (byte) (checksum >>> 8);
        header[11] = (byte) checksum;

        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.writeBytes(DESTINATION_MAC);
        frame.writeBytes(SOURCE_MAC);
        putShort(frame, 0x0800);
        frame.writeBytes(header);
        frame.writeBytes(payload);
        return frame.toByteArray();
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
