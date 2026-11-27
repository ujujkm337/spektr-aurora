package app.spektr.smartdns.dns;

import java.util.Arrays;

/**
 * Packet-level IPv4 + UDP + TCP inspector and builder for the local TUN DNS interface.
 */
public final class IpPacketUtils {

    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    private IpPacketUtils() {}

    public static final class ParsedIpv4Packet {
        public final int protocol;
        public final int ihl;
        public final byte[] srcIp;
        public final byte[] dstIp;
        public final int srcPort;
        public final int dstPort;
        public final byte[] payload;
        public final long tcpSeq;
        public final long tcpAck;
        public final int tcpFlags;
        public final int tcpPayloadLen;

        public ParsedIpv4Packet(
                int protocol,
                int ihl,
                byte[] srcIp,
                byte[] dstIp,
                int srcPort,
                int dstPort,
                byte[] payload,
                long tcpSeq,
                long tcpAck,
                int tcpFlags,
                int tcpPayloadLen
        ) {
            this.protocol = protocol;
            this.ihl = ihl;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
            this.payload = payload;
            this.tcpSeq = tcpSeq;
            this.tcpAck = tcpAck;
            this.tcpFlags = tcpFlags;
            this.tcpPayloadLen = tcpPayloadLen;
        }
    }

    public static ParsedIpv4Packet parseIpv4(byte[] buf, int length) {
        if (buf == null || length < 20) {
            return null;
        }
        int version = (buf[0] >> 4) & 0x0F;
        if (version != 4) {
            return null;
        }
        int ihl = (buf[0] & 0x0F) * 4;
        if (ihl < 20 || length < ihl) {
            return null;
        }
        int totalLen = ((buf[2] & 0xFF) << 8) | (buf[3] & 0xFF);
        int pktLen = (totalLen >= ihl && totalLen <= length) ? totalLen : length;

        int protocol = buf[9] & 0xFF;
        byte[] srcIp = Arrays.copyOfRange(buf, 12, 16);
        byte[] dstIp = Arrays.copyOfRange(buf, 16, 20);

        if (protocol == PROTO_UDP) {
            if (pktLen < ihl + 8) return null;
            int srcPort = ((buf[ihl] & 0xFF) << 8) | (buf[ihl + 1] & 0xFF);
            int dstPort = ((buf[ihl + 2] & 0xFF) << 8) | (buf[ihl + 3] & 0xFF);
            int udpLen = ((buf[ihl + 4] & 0xFF) << 8) | (buf[ihl + 5] & 0xFF);
            int dataStart = ihl + 8;
            int dataEnd = Math.min(pktLen, ihl + Math.max(8, udpLen));
            byte[] payload = Arrays.copyOfRange(buf, dataStart, dataEnd);
            return new ParsedIpv4Packet(
                    PROTO_UDP, ihl, srcIp, dstIp, srcPort, dstPort, payload, 0, 0, 0, 0
            );
        } else if (protocol == PROTO_TCP) {
            if (pktLen < ihl + 20) return null;
            int srcPort = ((buf[ihl] & 0xFF) << 8) | (buf[ihl + 1] & 0xFF);
            int dstPort = ((buf[ihl + 2] & 0xFF) << 8) | (buf[ihl + 3] & 0xFF);
            long seq = readUint32(buf, ihl + 4);
            long ack = readUint32(buf, ihl + 8);
            int dataOffset = ((buf[ihl + 12] >> 4) & 0x0F) * 4;
            int flags = buf[ihl + 13] & 0xFF;
            int tcpPayloadLen = Math.max(0, pktLen - ihl - Math.max(20, dataOffset));
            return new ParsedIpv4Packet(
                    PROTO_TCP, ihl, srcIp, dstIp, srcPort, dstPort, null, seq, ack, flags, tcpPayloadLen
            );
        }
        return null;
    }

    public static byte[] buildIpv4UdpPacket(
            byte[] srcIp,
            byte[] dstIp,
            int srcPort,
            int dstPort,
            byte[] udpPayload
    ) {
        int payloadLen = udpPayload != null ? udpPayload.length : 0;
        int udpLen = 8 + payloadLen;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];

        // IPv4 Header (20 bytes)
        pkt[0] = 0x45; // Version=4, IHL=5
        pkt[1] = 0x00;
        pkt[2] = (byte) ((totalLen >> 8) & 0xFF);
        pkt[3] = (byte) (totalLen & 0xFF);
        pkt[4] = 0x00;
        pkt[5] = 0x00;
        pkt[6] = 0x40; // Don't Fragment
        pkt[7] = 0x00;
        pkt[8] = 0x40; // TTL = 64
        pkt[9] = (byte) PROTO_UDP;
        System.arraycopy(srcIp, 0, pkt, 12, 4);
        System.arraycopy(dstIp, 0, pkt, 16, 4);

        int ipCsum = computeChecksum(pkt, 0, 20, 0);
        pkt[10] = (byte) ((ipCsum >> 8) & 0xFF);
        pkt[11] = (byte) (ipCsum & 0xFF);

        // UDP Header (8 bytes)
        pkt[20] = (byte) ((srcPort >> 8) & 0xFF);
        pkt[21] = (byte) (srcPort & 0xFF);
        pkt[22] = (byte) ((dstPort >> 8) & 0xFF);
        pkt[23] = (byte) (dstPort & 0xFF);
        pkt[24] = (byte) ((udpLen >> 8) & 0xFF);
        pkt[25] = (byte) (udpLen & 0xFF);
        pkt[26] = 0x00;
        pkt[27] = 0x00;

        if (payloadLen > 0) {
            System.arraycopy(udpPayload, 0, pkt, 28, payloadLen);
        }

        long pseudoSum = pseudoHeaderSum(srcIp, dstIp, PROTO_UDP, udpLen);
        int udpCsum = computeChecksum(pkt, 20, udpLen, pseudoSum);
        if (udpCsum == 0) {
            udpCsum = 0xFFFF; // RFC 768
        }
        pkt[26] = (byte) ((udpCsum >> 8) & 0xFF);
        pkt[27] = (byte) (udpCsum & 0xFF);
        return pkt;
    }

    /**
     * Builds an RFC 793 compliant TCP RST packet so opportunistic DoT probes on 10.215.173.2:853
     * immediately get Connection Refused (<1ms) instead of timing out.
     */
    public static byte[] buildIpv4TcpRst(ParsedIpv4Packet req) {
        if (req == null || req.protocol != PROTO_TCP) return null;
        // Never send RST in response to RST
        if ((req.tcpFlags & 0x04) != 0) return null;

        int totalLen = 40; // 20 IPv4 + 20 TCP
        byte[] pkt = new byte[totalLen];

        pkt[0] = 0x45;
        pkt[2] = 0x00;
        pkt[3] = (byte) totalLen;
        pkt[6] = 0x40;
        pkt[8] = 0x40;
        pkt[9] = (byte) PROTO_TCP;
        // Swap src and dst
        System.arraycopy(req.dstIp, 0, pkt, 12, 4);
        System.arraycopy(req.srcIp, 0, pkt, 16, 4);

        int ipCsum = computeChecksum(pkt, 0, 20, 0);
        pkt[10] = (byte) ((ipCsum >> 8) & 0xFF);
        pkt[11] = (byte) (ipCsum & 0xFF);

        // TCP Header
        pkt[20] = (byte) ((req.dstPort >> 8) & 0xFF);
        pkt[21] = (byte) (req.dstPort & 0xFF);
        pkt[22] = (byte) ((req.srcPort >> 8) & 0xFF);
        pkt[23] = (byte) (req.srcPort & 0xFF);

        long respSeq;
        long respAck;
        int respFlags;
        if ((req.tcpFlags & 0x10) != 0) {
            // Incoming had ACK: SEQ = incoming ACK, Flag = RST (0x04)
            respSeq = req.tcpAck;
            respAck = 0;
            respFlags = 0x04;
        } else {
            // Incoming SYN (no ACK): SEQ = 0, ACK = incoming SEQ + SYN/FIN + payload, Flags = RST|ACK (0x14)
            long advance = req.tcpPayloadLen;
            if ((req.tcpFlags & 0x02) != 0) advance += 1; // SYN
            if ((req.tcpFlags & 0x01) != 0) advance += 1; // FIN
            respSeq = 0;
            respAck = (req.tcpSeq + advance) & 0xFFFFFFFFL;
            respFlags = 0x14;
        }

        writeUint32(pkt, 24, respSeq);
        writeUint32(pkt, 28, respAck);
        pkt[32] = 0x50; // Data offset = 5 (20 bytes)
        pkt[33] = (byte) respFlags;
        pkt[34] = 0x00;
        pkt[35] = 0x00; // Window = 0

        long pseudoSum = pseudoHeaderSum(req.dstIp, req.srcIp, PROTO_TCP, 20);
        int tcpCsum = computeChecksum(pkt, 20, 20, pseudoSum);
        pkt[36] = (byte) ((tcpCsum >> 8) & 0xFF);
        pkt[37] = (byte) (tcpCsum & 0xFF);

        return pkt;
    }

    private static long pseudoHeaderSum(byte[] srcIp, byte[] dstIp, int proto, int length) {
        long sum = 0;
        sum += ((srcIp[0] & 0xFF) << 8) | (srcIp[1] & 0xFF);
        sum += ((srcIp[2] & 0xFF) << 8) | (srcIp[3] & 0xFF);
        sum += ((dstIp[0] & 0xFF) << 8) | (dstIp[1] & 0xFF);
        sum += ((dstIp[2] & 0xFF) << 8) | (dstIp[3] & 0xFF);
        sum += proto & 0xFF;
        sum += length & 0xFFFF;
        return sum;
    }

    public static int computeChecksum(byte[] buf, int offset, int length, long initialSum) {
        long sum = initialSum;
        int i = 0;
        while (i + 1 < length) {
            int word = ((buf[offset + i] & 0xFF) << 8) | (buf[offset + i + 1] & 0xFF);
            sum += word;
            i += 2;
        }
        if (i < length) {
            sum += (buf[offset + i] & 0xFF) << 8;
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private static long readUint32(byte[] buf, int offset) {
        return ((long) (buf[offset] & 0xFF) << 24)
                | ((long) (buf[offset + 1] & 0xFF) << 16)
                | ((long) (buf[offset + 2] & 0xFF) << 8)
                | (buf[offset + 3] & 0xFF);
    }

    private static void writeUint32(byte[] buf, int offset, long val) {
        buf[offset] = (byte) ((val >> 24) & 0xFF);
        buf[offset + 1] = (byte) ((val >> 16) & 0xFF);
        buf[offset + 2] = (byte) ((val >> 8) & 0xFF);
        buf[offset + 3] = (byte) (val & 0xFF);
    }
}
