package demo;

import java.util.TimerTask;

/**
 * Regression fixture reproducing the captured-param shape of a login-audit factory.
 * The callback captures the outer method's username/status/message parameters.
 */
public class AsyncFactory {
    private static final Logger sys_user_logger = LoggerFactory.getLogger("sys-user");

    public static TimerTask recordLogininfor(final String username, final String status, final String message) {
        return new TimerTask() {
            @Override
            public void run() {
                StringBuilder s = new StringBuilder();
                s.append(LogUtils.getBlock(username));
                s.append(LogUtils.getBlock(status));
                s.append(LogUtils.getBlock(message));
                sys_user_logger.info(s.toString());
            }
        };
    }
}