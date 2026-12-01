package hev.htproxy

object TProxyService {
    init {
        runCatching { System.loadLibrary("hev-socks5-tunnel") }
    }

    @JvmStatic
    external fun TProxyStartService(configPath: String, fd: Int): Boolean

    @JvmStatic
    external fun TProxyStopService()

    @JvmStatic
    external fun TProxyGetStats(): LongArray?

    @JvmStatic
    external fun TProxyIsRunning(): Boolean
}
