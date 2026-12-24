package demo;

public class LogUtils {
    /** Only wraps; does not strip CR/LF. */
    public static String getBlock(Object msg) {
        if (msg == null) {
            msg = "";
        }
        return "[" + msg.toString() + "]";
    }
}