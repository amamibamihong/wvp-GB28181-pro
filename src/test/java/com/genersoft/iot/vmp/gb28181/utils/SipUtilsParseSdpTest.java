package com.genersoft.iot.vmp.gb28181.utils;

import com.genersoft.iot.vmp.gb28181.bean.Gb28181Sdp;
import org.junit.jupiter.api.Test;

import javax.sdp.SdpParseException;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link SipUtils#parseSDP(String)} 对设备侧 SDP 兼容处理的测试。
 *
 * <p>背景：实测海康 IP Camera 回的 INVITE 200 OK 里，{@code o=} 与 {@code c=}
 * 两行不填地址（形如 {@code o=<id> 1549 1549 IN IP4 }），javax.sdp 的
 * {@code OriginFieldParser} 会抛 {@code Missing host name}，导致 ACK 发不出、
 * 点播超时。修补只在解析失败后进行，正常 SDP 不应被改写。
 */
class SipUtilsParseSdpTest {

    /** 海康摄像头实际回给 wvp 的 SDP，o= 与 c= 地址均为空。 */
    private static final String HIKVISION_EMPTY_ADDRESS_SDP =
            "v=0\r\n"
            + "o=35020000001320000001 1549 1549 IN IP4 \r\n"
            + "s=Play\r\n"
            + "c=IN IP4 \r\n"
            + "t=0 0\r\n"
            + "m=video 15060 TCP/RTP/AVP 96\r\n"
            + "a=setup:active\r\n"
            + "a=sendonly\r\n"
            + "a=streamnumber:0\r\n"
            + "a=rtpmap:96 PS/90000\r\n"
            + "a=filesize:0\r\n"
            + "y=0200005149\r\n"
            + "f=v/5/2560x1440/25/1/3072a/1/8/1\r\n";

    /** 地址完整的规范 SDP，用于确认修补不会误伤。 */
    private static final String NORMAL_SDP =
            "v=0\r\n"
            + "o=34020000001320000001 0 0 IN IP4 172.16.16.240\r\n"
            + "s=Play\r\n"
            + "c=IN IP4 172.16.16.240\r\n"
            + "t=0 0\r\n"
            + "m=video 15060 TCP/RTP/AVP 96\r\n"
            + "a=setup:active\r\n"
            + "a=sendonly\r\n"
            + "a=rtpmap:96 PS/90000\r\n"
            + "y=0200005149\r\n"
            + "f=v/5/2560x1440/25/1/3072a/1/8/1\r\n";

    @Test
    void 空地址的o行和c行应能解析出设备ID() throws SdpParseException {
        Gb28181Sdp sdp = SipUtils.parseSDP(HIKVISION_EMPTY_ADDRESS_SDP);

        assertNotNull(sdp.getBaseSdb(), "SDP 主体不应为空");
        assertEquals("35020000001320000001", sdp.getBaseSdb().getOrigin().getUsername(),
                "o= 行的 username 就是设备ID，必须原样保留");
        assertEquals("0200005149", sdp.getSsrc(), "y= 行的 SSRC 应被提取");
        assertEquals("v/5/2560x1440/25/1/3072a/1/8/1", sdp.getMediaDescription(),
                "f= 行的媒体描述应被提取");
    }

    @Test
    void 正常SDP解析结果不受影响() throws SdpParseException {
        Gb28181Sdp sdp = SipUtils.parseSDP(NORMAL_SDP);

        assertEquals("34020000001320000001", sdp.getBaseSdb().getOrigin().getUsername());
        assertEquals("172.16.16.240", sdp.getBaseSdb().getOrigin().getAddress(),
                "正常 SDP 的 o= 地址必须保持原值，不能被占位地址覆盖");
        assertEquals("172.16.16.240", sdp.getBaseSdb().getConnection().getAddress(),
                "正常 SDP 的 c= 地址必须保持原值");
        assertEquals("0200005149", sdp.getSsrc());
    }

    @Test
    void 仅o行为空时也应能解析() throws SdpParseException {
        String onlyOriginEmpty = "v=0\r\n"
                + "o=35020000001320000001 1549 1549 IN IP4 \r\n"
                + "s=Play\r\n"
                + "c=IN IP4 172.16.16.240\r\n"
                + "t=0 0\r\n"
                + "m=video 15060 TCP/RTP/AVP 96\r\n"
                + "a=rtpmap:96 PS/90000\r\n";

        Gb28181Sdp sdp = SipUtils.parseSDP(onlyOriginEmpty);

        assertEquals("35020000001320000001", sdp.getBaseSdb().getOrigin().getUsername());
        assertEquals("172.16.16.240", sdp.getBaseSdb().getConnection().getAddress(),
                "原本正常的 c= 行不应被改写");
    }

    @Test
    void 无y和f字段的SDP仍走原有分支() throws SdpParseException {
        String plainSdp = "v=0\r\n"
                + "o=34020000001320000001 0 0 IN IP4 172.16.16.240\r\n"
                + "s=Play\r\n"
                + "c=IN IP4 172.16.16.240\r\n"
                + "t=0 0\r\n"
                + "m=video 15060 TCP/RTP/AVP 96\r\n"
                + "a=rtpmap:96 PS/90000\r\n";

        Gb28181Sdp sdp = SipUtils.parseSDP(plainSdp);

        assertNull(sdp.getSsrc(), "无 y= 行时 SSRC 应为空");
        assertNull(sdp.getMediaDescription(), "无 f= 行时媒体描述应为空");
        assertEquals("34020000001320000001", sdp.getBaseSdb().getOrigin().getUsername());
    }
}
