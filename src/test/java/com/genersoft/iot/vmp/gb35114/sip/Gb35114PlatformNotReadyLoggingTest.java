package com.genersoft.iot.vmp.gb35114.sip;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.genersoft.iot.vmp.conf.UserSetting;
import com.genersoft.iot.vmp.gb28181.bean.Platform;
import com.genersoft.iot.vmp.gb28181.bean.SubscribeHolder;
import com.genersoft.iot.vmp.gb28181.dao.PlatformMapper;
import com.genersoft.iot.vmp.gb28181.service.impl.PlatformServiceImpl;
import com.genersoft.iot.vmp.gb28181.transmit.cmd.ISIPCommanderForPlatform;
import com.genersoft.iot.vmp.gb28181.task.platformStatus.PlatformStatusTaskRunner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

import java.lang.reflect.Field;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * 级联注册遇到「GB35114 证书未就绪」时的日志口径。
 */
class Gb35114PlatformNotReadyLoggingTest {

    private static final String SERVER_A = "34020000002000000001";
    private static final String SERVER_B = "34020000002000000002";

    private PlatformServiceImpl service;
    private PlatformMapper platformMapper;
    private PlatformStatusTaskRunner statusTaskRunner;
    private ISIPCommanderForPlatform commander;
    private ListAppender<ILoggingEvent> logs;

    private static void inject(Object target, String field, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }

    private static Platform platform(String serverGBId, String name) {
        Platform p = new Platform();
        p.setName(name);
        p.setServerGBId(serverGBId);
        p.setServerId("server-1");
        p.setRegisterWay(3);
        return p;
    }

    /** 本类用到的日志条数，按级别过滤。 */
    private long count(Level level) {
        long n = 0;
        for (ILoggingEvent e : logs.list) {
            if (e.getLevel().equals(level)) {
                n++;
            }
        }
        return n;
    }

    @BeforeEach
    void setUp() throws Exception {
        service = new PlatformServiceImpl();
        platformMapper = Mockito.mock(PlatformMapper.class);
        statusTaskRunner = Mockito.mock(PlatformStatusTaskRunner.class);
        commander = Mockito.mock(ISIPCommanderForPlatform.class);
        UserSetting userSetting = new UserSetting();
        userSetting.setServerId("server-1");

        inject(service, "platformMapper", platformMapper);
        inject(service, "statusTaskRunner", statusTaskRunner);
        inject(service, "subscribeHolder", Mockito.mock(SubscribeHolder.class));
        inject(service, "userSetting", userSetting);
        inject(service, "commanderForPlatform", commander);
        // statusLostCheck 在启动 60 秒内直接返回（等启动注销流程结束），单测里显式放行
        inject(service, "startupUnregisterFinished", true);

        Logger logger = (Logger) LoggerFactory.getLogger(PlatformServiceImpl.class);
        logs = new ListAppender<>();
        logs.start();
        logger.addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(PlatformServiceImpl.class)).detachAppender(logs);
        logs.stop();
    }

    /**
     * 上级绑定的设备证书尚未签发：注册被拒属于正常业务状态。
     * 连跑三轮丢失检测，应只记一条 warn、零条 error、不带堆栈，且异常不冲出定时任务。
     */
    @Test
    void pendingCertIsOneWarnWithoutErrorOrStack() throws Exception {
        Platform a = platform(SERVER_A, "上级甲");
        when(platformMapper.queryServerIdsWithEnableAndServer("server-1")).thenReturn(List.of(a));
        doThrow(new Gb35114Exception("证书 #4 类型为 DEVICE_IDENTITY 尚未签发（无证书内容）"))
                .when(commander).register(any(), isNull(), any(), isNull());

        for (int i = 0; i < 3; i++) {
            assertDoesNotThrow(service::statusLostCheck, "证书未就绪不能冲出定时任务");
        }

        verify(commander, times(3)).register(eq(a), isNull(), any(), isNull());
        assertEquals(0, count(Level.ERROR), "证书未就绪不是系统故障，不能记 error");
        assertEquals(1, count(Level.WARN), "同一原因只提示一次");
        ILoggingEvent warn = logs.list.get(0);
        assertNull(warn.getThrowableProxy(), "warn 不带堆栈");
        assertTrue(warn.getFormattedMessage().contains("尚未签发"), "实际: " + warn.getFormattedMessage());
        assertTrue(warn.getFormattedMessage().contains(SERVER_A), "实际: " + warn.getFormattedMessage());
    }

    /** 拒绝原因变了（例如从「尚未签发」变成「已吊销」）要重新提示，运维才能看到新的状态。 */
    @Test
    void changedReasonIsLoggedAgain() throws Exception {
        Platform a = platform(SERVER_A, "上级甲");
        when(platformMapper.queryServerIdsWithEnableAndServer("server-1")).thenReturn(List.of(a));
        doThrow(new Gb35114Exception("原因甲"))
                .doThrow(new Gb35114Exception("原因乙"))
                .when(commander).register(any(), isNull(), any(), isNull());

        service.statusLostCheck();
        service.statusLostCheck();

        assertEquals(2, count(Level.WARN));
        assertEquals(0, count(Level.ERROR));
    }

    /** 一个上级的证书没配好，不能影响其它上级正常注册。 */
    @Test
    void otherPlatformStillRegisters() throws Exception {
        Platform a = platform(SERVER_A, "上级甲");
        Platform b = platform(SERVER_B, "上级乙");
        when(platformMapper.queryServerIdsWithEnableAndServer("server-1")).thenReturn(List.of(a, b));
        doThrow(new Gb35114Exception("证书尚未签发")).when(commander).register(eq(a), isNull(), any(), isNull());

        assertDoesNotThrow(service::statusLostCheck);

        verify(commander).register(eq(a), isNull(), any(), isNull());
        verify(commander).register(eq(b), isNull(), any(), isNull());
    }

    /** 回归保护：真正的发送失败仍然按 error 记，不能被这次调整一起降级。 */
    @Test
    void sipFailureIsStillError() throws Exception {
        Platform a = platform(SERVER_A, "上级甲");
        when(platformMapper.queryServerIdsWithEnableAndServer("server-1")).thenReturn(List.of(a));
        doThrow(new javax.sip.SipException("socket closed"))
                .when(commander).register(any(), isNull(), any(), isNull());

        assertDoesNotThrow(service::statusLostCheck);

        assertEquals(1, count(Level.ERROR));
        assertEquals(0, count(Level.WARN));
    }
}
