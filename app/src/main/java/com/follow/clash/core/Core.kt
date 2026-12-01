package com.follow.clash.core

import android.content.Context
import android.net.TrafficStats
import android.os.Process as AndroidProcess
import android.util.Log
import hev.htproxy.TProxyService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/**
 * WolfShift + WolfCore Drop-in Core Engine replacing Mihomo / FlClash JNI (libcore.so).
 */
data object Core {
    private const val TAG = "WolfShiftCore"
    private const val DEFAULT_HTTP_PORT = 2080
    private const val DEFAULT_SOCKS_PORT = 2081
    private val executor = Executors.newCachedThreadPool()

    @Volatile private var appContext: Context? = null
    @Volatile private var wolfCoreProcess: Process? = null
    @Volatile private var eventListener: InvokeInterface? = null
    @Volatile private var activeHttpPort: Int = DEFAULT_HTTP_PORT
    @Volatile private var activeSocksPort: Int = DEFAULT_SOCKS_PORT
    @Volatile private var activeGroupName: String = "WhiteDNS Proxy"
    @Volatile private var activeProxyName: String = ""
    @Volatile private var lastDnsServers: String = "1.1.1.1,8.8.8.8"
    @Volatile private var lastProcessLog: String = ""
    private val tunRunning = AtomicBoolean(false)

    private val loadedProxies = ConcurrentHashMap<String, JSONObject>()
    private val proxyOrder = mutableListOf<String>()
    private val lastRxBytes = AtomicLong(0L)
    private val lastTxBytes = AtomicLong(0L)
    private val baseRxBytes = AtomicLong(0L)
    private val baseTxBytes = AtomicLong(0L)

    fun initContext(context: Context) {
        appContext = context.applicationContext
    }

    internal fun buildHostAttestToken(packageName: String = "com.direwolf.app"): String {
        val bucket = (System.currentTimeMillis() / 1000L) / 60L
        val a = intArrayOf(0x44, 0x77, 0x91, 0x3A, 0xC5, 0x18, 0x6E, 0xB2, 0x0F, 0x54, 0x89, 0xD1, 0x2C, 0x73, 0xA6, 0x4E)
        val b = intArrayOf(0x19, 0x22, 0xF3, 0x5B, 0x98, 0x4D, 0x31, 0xE7, 0x5A, 0x07, 0xC4, 0x83, 0x6F, 0x11, 0xF9, 0x2B)
        val key = ByteArray(a.size) { i -> (a[i] xor b[i]).toByte() }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val digest = mac.doFinal("$packageName:$bucket".toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return "$bucket:$hex"
    }

    internal fun configureWolfCoreEnv(ctx: Context, pb: ProcessBuilder) {
        val env = pb.environment()
        env["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
        env["HOME"] = ctx.filesDir.absolutePath
        env["TMPDIR"] = ctx.cacheDir.absolutePath
        env["DW_HOST_ATTEST"] = buildHostAttestToken("com.direwolf.app")
        runCatching {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            val sysDns = cm?.activeNetwork?.let { net -> cm.getLinkProperties(net)?.dnsServers }
                ?.mapNotNull { it.hostAddress?.trim() }
                ?.filter { it.isNotEmpty() && !it.startsWith("127.") && it != "::1" }
                .orEmpty()
            if (sysDns.isNotEmpty()) env["WOLFFANG_SYSTEM_DNS"] = sysDns.joinToString(",")
        }
    }

    private fun resolveWolfCoreBinary(): File? {
        val ctx = appContext ?: return null
        val f = File(ctx.applicationInfo.nativeLibraryDir, "libwolfcore.so")
        return if (f.exists() && f.canExecute()) f else null
    }

    private fun workDir(): File {
        val ctx = appContext
        val base = if (ctx != null) File(ctx.filesDir, "wolfshift") else File("/data/local/tmp/wolfshift")
        return base.apply { mkdirs() }
    }

    fun forceGC() { System.gc() }
    fun updateDNS(dns: String) { if (dns.isNotBlank()) lastDnsServers = dns }
    fun suspended(suspended: Boolean) { Log.d(TAG, "WolfShift suspended=$suspended") }

    fun startTun(
        fd: Int,
        protect: (Int) -> Boolean,
        resolverProcess: (protocol: Int, source: InetSocketAddress, target: InetSocketAddress, uid: Int) -> String,
        stack: String,
        address: String,
        dns: String,
    ) {
        stopTun()
        if (dns.isNotBlank()) lastDnsServers = dns
        val cfgFile = File(workDir(), "hev-tun.yml")
        val primaryDns = lastDnsServers.split(",", " ").firstOrNull { it.isNotBlank() } ?: "1.1.1.1"
        val yaml = buildString {
            appendLine("tunnel:")
            appendLine("  mtu: 1380")
            appendLine("  ipv4: 10.255.0.2")
            appendLine("socks5:")
            appendLine("  port: $activeSocksPort")
            appendLine("  address: 127.0.0.1")
            appendLine("  udp: 'udp'")
            appendLine("  udp-address: 127.0.0.1")
            appendLine("mapdns:")
            appendLine("  address: 10.255.0.1")
            appendLine("  port: 53")
            appendLine("  network: 198.18.0.0")
            appendLine("  netmask: 255.254.0.0")
            appendLine("  cache-size: 10000")
            appendLine("misc:")
            appendLine("  task-stack-size: 294912")
            appendLine("  tcp-buffer-size: 262144")
            appendLine("  tcp-read-write-timeout: 300000")
            appendLine("  udp-read-write-timeout: 60000")
            appendLine("  log-level: warn")
        }
        cfgFile.writeText(yaml)
        tunRunning.set(true)
        thread(name = "wolfshift-tun", isDaemon = true) {
            runCatching { TProxyService.TProxyStartService(cfgFile.absolutePath, fd) }
                .onFailure { Log.e(TAG, "TProxyStartService failed: ${it.message}", it) }
            tunRunning.set(false)
        }
    }

    fun stopTun() {
        if (tunRunning.getAndSet(false)) {
            runCatching { TProxyService.TProxyStopService() }
        }
    }

    fun callSetEventListener(cb: ((result: String?) -> Unit)?) {
        eventListener = if (cb == null) null else object : InvokeInterface {
            override fun onResult(result: String?) { cb(result) }
        }
    }

    fun quickSetup(
        initParamsString: String,
        setupParamsString: String,
        cb: (result: String?) -> Unit,
    ) {
        executor.execute {
            try {
                val initObj = runCatching { JSONObject(initParamsString) }.getOrDefault(JSONObject())
                val setupObj = runCatching { JSONObject(setupParamsString) }.getOrDefault(JSONObject())
                val homeDir = initObj.optString("home-dir", "").ifBlank {
                    appContext?.let { File(it.filesDir, "mihomo").absolutePath } ?: workDir().absolutePath
                }

                val selectedMap = setupObj.optJSONObject("selected-map")
                if (selectedMap != null && selectedMap.length() > 0) {
                    val firstKey = selectedMap.keys().next()
                    activeGroupName = firstKey
                    activeProxyName = selectedMap.optString(firstKey, "")
                }

                val candidates = listOf(
                    setupObj.optString("config-path", ""),
                    setupObj.optString("path", ""),
                    File(homeDir, "config.yaml").absolutePath,
                    File(homeDir, "profile.yaml").absolutePath,
                ).filter { it.isNotBlank() }.map { File(it) }

                val cfgFile = candidates.firstOrNull { it.exists() && it.length() > 0L }
                if (cfgFile != null) {
                    parseRuntimeConfigProxies(cfgFile)
                }

                val err = launchWolfShiftCore()
                cb(err)
            } catch (e: Exception) {
                Log.e(TAG, "quickSetup failed", e)
                cb(e.message ?: "WolfShift setup failed")
            }
        }
    }

    fun invokeAction(data: String, cb: (result: String?) -> Unit) {
        executor.execute {
            try {
                val req = JSONObject(data)
                val id = req.optString("id", "")
                val method = req.optString("method", "")
                val rawArg = req.opt("data")
                val resp = JSONObject().put("id", id).put("method", method).put("code", 0)

                when (method) {
                    "getProxies" -> {
                        val proxiesObj = JSONObject()
                        val allArr = JSONArray()
                        synchronized(proxyOrder) {
                            for (name in proxyOrder) {
                                allArr.put(name)
                                val p = loadedProxies[name]
                                proxiesObj.put(name, JSONObject().apply {
                                    put("name", name)
                                    put("type", p?.optString("type", "WolfCore") ?: "WolfCore")
                                    put("udp", true)
                                    put("history", JSONArray())
                                })
                            }
                        }
                        val current = activeProxyName.ifBlank { synchronized(proxyOrder) { proxyOrder.firstOrNull() ?: "" } }
                        for (grpName in setOf(activeGroupName, "WhiteDNS Proxy", "WhiteDNS Auto", "PROXY")) {
                            if (grpName.isNotBlank()) {
                                proxiesObj.put(grpName, JSONObject().apply {
                                    put("name", grpName)
                                    put("type", "Selector")
                                    put("now", current)
                                    put("all", allArr)
                                    put("udp", true)
                                })
                            }
                        }
                        resp.put("data", JSONObject().put("proxies", proxiesObj))
                    }
                    "changeProxy" -> {
                        val argObj = runCatching { JSONObject(rawArg?.toString() ?: "{}") }.getOrDefault(JSONObject())
                        val grp = argObj.optString("group-name", activeGroupName)
                        val px = argObj.optString("proxy-name", "")
                        if (grp.isNotBlank()) activeGroupName = grp
                        if (px.isNotBlank()) activeProxyName = px
                        resp.put("data", launchWolfShiftCore())
                    }
                    "asyncTestDelay" -> {
                        val argObj = runCatching { JSONObject(rawArg?.toString() ?: "{}") }.getOrDefault(JSONObject())
                        val pxName = argObj.optString("proxy-name", activeProxyName)
                        val timeoutMs = argObj.optInt("timeout", 5000).coerceIn(1000, 15000)
                        val rtt = measureProxyDelay(pxName, timeoutMs)
                        resp.put("data", JSONObject().put("name", pxName).put("value", rtt).toString())
                    }
                    "getTraffic" -> resp.put("data", getTraffic(true))
                    "shutdown" -> {
                        stopTun()
                        stopWolfShiftProcess()
                        resp.put("data", "")
                    }
                    else -> resp.put("data", "")
                }
                cb(resp.toString())
            } catch (e: Exception) {
                cb(JSONObject().put("data", e.message ?: "error").toString())
            }
        }
    }

    fun getTraffic(onlyStatisticsProxy: Boolean): String {
        val uid = AndroidProcess.myUid()
        val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
        val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
        val prevRx = lastRxBytes.getAndSet(rx)
        val prevTx = lastTxBytes.getAndSet(tx)
        val downDelta = if (prevRx > 0L) (rx - prevRx).coerceAtLeast(0L) else 0L
        val upDelta = if (prevTx > 0L) (tx - prevTx).coerceAtLeast(0L) else 0L
        return JSONObject().put("up", upDelta).put("down", downDelta).toString()
    }

    fun getTotalTraffic(onlyStatisticsProxy: Boolean): String {
        val uid = AndroidProcess.myUid()
        val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
        val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
        return JSONObject()
            .put("up", (tx - baseTxBytes.get()).coerceAtLeast(0L))
            .put("down", (rx - baseRxBytes.get()).coerceAtLeast(0L))
            .toString()
    }

    private fun parseRuntimeConfigProxies(cfgFile: File) {
        loadedProxies.clear()
        synchronized(proxyOrder) { proxyOrder.clear() }
        if (!cfgFile.exists()) return
        val text = runCatching { cfgFile.readText() }.getOrDefault("")
        Regex("""(?:mixed-port|socks-port)\s*:\s*(\d+)""").find(text)?.groupValues?.getOrNull(1)?.toIntOrNull()?.let { p ->
            if (p in 1024..65530) { activeHttpPort = p; activeSocksPort = p + 1 }
        }

        val lines = text.lines()
        var inProxies = false
        var currentObj: JSONObject? = null
        fun flushCurrent() {
            val obj = currentObj ?: return
            val name = obj.optString("name", "").trim()
            if (name.isNotEmpty()) {
                loadedProxies[name] = obj
                synchronized(proxyOrder) { if (!proxyOrder.contains(name)) proxyOrder.add(name) }
            }
            currentObj = null
        }

        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            if (trimmed.startsWith("proxies:")) { inProxies = true; continue }
            if (inProxies && !rawLine.startsWith(" ") && !rawLine.startsWith("\t") && !trimmed.startsWith("-")) {
                flushCurrent(); inProxies = false; continue
            }
            if (!inProxies) continue
            if (trimmed.startsWith("- {") && trimmed.endsWith("}")) {
                flushCurrent()
                runCatching {
                    val obj = JSONObject(trimmed.removePrefix("- ").trim())
                    val name = obj.optString("name", "").trim()
                    if (name.isNotEmpty()) {
                        loadedProxies[name] = obj
                        synchronized(proxyOrder) { if (!proxyOrder.contains(name)) proxyOrder.add(name) }
                    }
                }
            } else if (trimmed.startsWith("- ")) {
                flushCurrent()
                currentObj = JSONObject()
                val kv = trimmed.removePrefix("- ").trim()
                val idx = kv.indexOf(':')
                if (idx > 0) {
                    currentObj?.put(kv.substring(0, idx).trim(), unquoteYaml(kv.substring(idx + 1).trim()))
                }
            } else if (currentObj != null) {
                val idx = trimmed.indexOf(':')
                if (idx > 0) {
                    currentObj?.put(trimmed.substring(0, idx).trim(), unquoteYaml(trimmed.substring(idx + 1).trim()))
                }
            }
        }
        flushCurrent()

        if (activeProxyName.isBlank()) {
            activeProxyName = synchronized(proxyOrder) { proxyOrder.firstOrNull() ?: "" }
        }
    }

    private fun unquoteYaml(raw: String): String {
        if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
            return raw.substring(1, raw.length - 1).replace("''", "'")
        }
        if (raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
            return raw.substring(1, raw.length - 1)
        }
        return raw
    }

    private fun launchWolfShiftCore(): String {
        stopWolfShiftProcess()
        val ctx = appContext ?: return "Application context not initialized"
        val bin = resolveWolfCoreBinary() ?: return "libwolfcore.so missing in nativeLibraryDir"

        val uid = AndroidProcess.myUid()
        baseRxBytes.set(TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L))
        baseTxBytes.set(TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L))

        val orderedUris = JSONArray()
        val seen = HashSet<String>()
        val orderedNames = synchronized(proxyOrder) { proxyOrder.toList() }
        val sorted = if (activeProxyName.isNotBlank() && loadedProxies.containsKey(activeProxyName)) {
            listOf(activeProxyName) + orderedNames.filter { it != activeProxyName }
        } else {
            orderedNames
        }

        for (name in sorted) {
            val p = loadedProxies[name] ?: continue
            val rawUri = p.optString("raw-uri", "").ifBlank { synthesizeUriFromProxy(p) }.trim()
            if (rawUri.isNotEmpty() && !rawUri.startsWith("ikev2://", ignoreCase = true) && seen.add(rawUri)) {
                orderedUris.put(rawUri)
            }
        }
        if (orderedUris.length() == 0) {
            return "No runnable proxy URIs found in active profile"
        }

        val routingObj = JSONObject().apply {
            put("remote_dns", "1.1.1.1")
            put("domestic_dns", "8.8.8.8")
            put("bypass_lan", true)
            put("bypass_iran", false)
            put("bypass_country", "off")
            put("block_ads", false)
            put("block_malware", false)
            put("sniffing_enabled", true)
        }

        val wsReq = JSONObject().apply {
            put("uris", orderedUris)
            put("strategy", "auto-best")
            put("socks_port", activeSocksPort)
            put("http_port", activeHttpPort)
            put("allow_lan", false)
            put("work_dir", workDir().absolutePath)
            put("native_lib_dir", ctx.applicationInfo.nativeLibraryDir)
            put("probe_interval_sec", 25)
            put("migration_threshold_ms", 650)
            put("routing", routingObj)
        }

        val cfgFile = File(workDir(), "wolfshift-pool.json").apply { writeText(wsReq.toString()) }
        val pb = ProcessBuilder(listOf(bin.absolutePath, "wolfshift", "-c", cfgFile.absolutePath))
            .directory(workDir())
            .redirectErrorStream(true)
        configureWolfCoreEnv(ctx, pb)

        lastProcessLog = ""
        val proc = pb.start()
        wolfCoreProcess = proc
        thread(name = "wolfshift-log", isDaemon = true) {
            runCatching {
                proc.inputStream.bufferedReader().useLines { lines ->
                    val errFile = File(File(ctx.filesDir, "mihomo").apply { mkdirs() }, "service_error.log")
                    runCatching { errFile.writeText("") }
                    lines.forEach { line ->
                        lastProcessLog = line
                        Log.d(TAG, "[WolfShift] $line")
                        runCatching { errFile.appendText("[WolfShift] $line\n") }
                    }
                }
            }
        }

        val deadline = System.currentTimeMillis() + 5000L
        while (System.currentTimeMillis() < deadline && proc.isAlive) {
            val open = runCatching {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", activeSocksPort), 250) }
                true
            }.getOrDefault(false)
            if (open) return ""
            Thread.sleep(100)
        }
        return if (proc.isAlive) "" else "WolfShift exited (code=${runCatching { proc.exitValue() }.getOrDefault(-1)}): ${lastProcessLog.ifBlank { "no output" }}"
    }

    private fun stopWolfShiftProcess() {
        val p = wolfCoreProcess
        wolfCoreProcess = null
        if (p != null) {
            runCatching { p.destroy() }
            runCatching { if (p.isAlive) p.destroyForcibly() }
        }
    }

    private fun synthesizeUriFromProxy(p: JSONObject): String {
        val type = p.optString("type", "").lowercase()
        val server = p.optString("server", "").trim()
        val port = p.optInt("port", 443)
        val name = java.net.URLEncoder.encode(p.optString("name", "node"), "UTF-8")
        if (server.isEmpty()) return ""
        return when (type) {
            "vless" -> "vless://${p.optString("uuid")}@$server:$port?type=${p.optString("network", "tcp")}&sni=${p.optString("servername", server)}#$name"
            "trojan" -> "trojan://${p.optString("password")}@$server:$port?sni=${p.optString("sni", server)}#$name"
            "hysteria2" -> "hysteria2://${p.optString("password")}@$server:$port?sni=${p.optString("sni", server)}#$name"
            "ss" -> "ss://${p.optString("cipher", "aes-256-gcm")}:${p.optString("password")}@$server:$port#$name"
            "socks5" -> "socks5://$server:$port#$name"
            else -> "$type://${p.optString("uuid", p.optString("password"))}@$server:$port#$name"
        }
    }

    private fun measureProxyDelay(proxyName: String, timeoutMs: Int): Int {
        val p = loadedProxies[proxyName] ?: return -1
        val host = p.optString("server", "").trim()
        val port = p.optInt("port", 443)
        if (host.isEmpty()) return -1
        val t0 = System.currentTimeMillis()
        return runCatching {
            Socket().use { s -> s.connect(InetSocketAddress(InetAddress.getByName(host), port), timeoutMs) }
            (System.currentTimeMillis() - t0).toInt().coerceAtLeast(1)
        }.getOrDefault(-1)
    }
}
