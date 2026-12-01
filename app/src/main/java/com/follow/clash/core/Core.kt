package com.follow.clash.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.TrafficStats
import android.os.Process as AndroidProcess
import android.util.Base64
import android.util.Log
import hev.htproxy.TProxyService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/**
 * WolfShift + WolfCore Drop-in Core Engine replacing Mihomo / FlClash JNI (libcore.so).
 * Runs libwolfcore.so (wolfshift) + libhev-socks5-tunnel.so (with mapdns) for Android TUN.
 */
data object Core {
    private const val TAG = "WolfShiftCore"
    private const val DEFAULT_HTTP_PORT = 2080
    private const val DEFAULT_SOCKS_PORT = 2081
    private const val TUN_IPV4 = "10.255.0.2"
    private const val MAPDNS_ADDR = "10.255.0.1"
    private const val MAPDNS_NET = "198.18.0.0"
    private const val MAPDNS_MASK = "255.254.0.0"
    private const val TUN_MTU = 1380

    private val executor = Executors.newCachedThreadPool()

    @Volatile private var appContext: Context? = null
    @Volatile private var wolfCoreProcess: Process? = null
    @Volatile private var eventListener: InvokeInterface? = null
    @Volatile private var activeHttpPort: Int = DEFAULT_HTTP_PORT
    @Volatile private var activeSocksPort: Int = DEFAULT_SOCKS_PORT
    @Volatile private var activeGroupName: String = "WhiteDNS Proxy"
    @Volatile private var activeProxyName: String = ""
    @Volatile private var lastConfigPath: String = ""
    @Volatile private var lastDnsServers: String = "1.1.1.1,8.8.8.8"
    @Volatile private var tunRunning = AtomicBoolean(false)

    private val loadedProxies = ConcurrentHashMap<String, JSONObject>()
    private val proxyOrder = mutableListOf<String>()
    private val lastRxBytes = AtomicLong(0L)
    private val lastTxBytes = AtomicLong(0L)
    private val baseRxBytes = AtomicLong(0L)
    private val baseTxBytes = AtomicLong(0L)

    fun initContext(context: Context) {
        appContext = context.applicationContext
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

    private fun stderrLogFile(): File? {
        val ctx = appContext ?: return null
        return File(ctx.filesDir, "service_error.log").apply { parentFile?.mkdirs() }
    }

    private fun appendDiag(line: String) {
        Log.d(TAG, line)
        runCatching {
            stderrLogFile()?.appendText("$line\n")
        }
    }

    private fun buildHostAttestToken(): String {
        val bucket = (System.currentTimeMillis() / 1000L) / 60L
        val bucketStr = bucket.toString()
        val a = intArrayOf(0x44, 0x77, 0x91, 0x3A, 0xC5, 0x18, 0x6E, 0xB2, 0x0F, 0x54, 0x89, 0xD1, 0x2C, 0x73, 0xA6, 0x4E)
        val b = intArrayOf(0x19, 0x22, 0xF3, 0x5B, 0x98, 0x4D, 0x31, 0xE7, 0x5A, 0x07, 0xC4, 0x83, 0x6F, 0x11, 0xF9, 0x2B)
        val key = ByteArray(a.size) { i -> (a[i] xor b[i]).toByte() }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val digest = mac.doFinal("com.direwolf.app:$bucketStr".toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return "$bucketStr:$hex"
    }

    private fun ensureAndroidCaBundleFile(ctx: Context): File? {
        return runCatching {
            val pemFile = File(ctx.filesDir, "android-ca-bundle.pem")
            if (pemFile.exists() && pemFile.length() > 4096L) return pemFile
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val sb = StringBuilder()
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                sb.append("-----BEGIN CERTIFICATE-----\n")
                sb.append(Base64.encodeToString(cert.encoded, Base64.NO_WRAP).chunked(64).joinToString("\n"))
                sb.append("\n-----END CERTIFICATE-----\n")
            }
            if (sb.isNotEmpty()) {
                pemFile.writeText(sb.toString())
                pemFile
            } else null
        }.getOrNull()
    }

    fun configureWolfCoreEnv(ctx: Context, pb: ProcessBuilder) {
        val env = pb.environment()
        env["DW_HOST_ATTEST"] = buildHostAttestToken()
        env["HOME"] = ctx.filesDir.absolutePath
        env["TMPDIR"] = ctx.cacheDir.absolutePath
        env["XRAY_LOCATION_ASSET"] = ctx.filesDir.absolutePath
        env["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
        ensureAndroidCaBundleFile(ctx)?.let { pem ->
            env["SSL_CERT_FILE"] = pem.absolutePath
        }
        runCatching {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val sysDns = cm?.activeNetwork?.let { net -> cm.getLinkProperties(net)?.dnsServers }
                ?.mapNotNull { it.hostAddress?.trim() }
                ?.filter { it.isNotEmpty() && !it.startsWith("127.") && it != "::1" && !it.startsWith("10.255.") }
                .orEmpty()
            if (sysDns.isNotEmpty()) {
                env["WOLFFANG_SYSTEM_DNS"] = sysDns.joinToString(",")
                env["WOLFCORE_DNS"] = (sysDns + listOf("1.1.1.1", "8.8.8.8")).distinct().joinToString(",")
            }
        }
    }

    fun forceGC() {
        System.gc()
    }

    fun updateDNS(dns: String) {
        if (dns.isNotBlank()) {
            lastDnsServers = dns
        }
    }

    fun suspended(suspended: Boolean) {
        Log.d(TAG, "WolfShift suspended=$suspended")
    }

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
        val dir = workDir()
        val cfgFile = File(dir, "hev-tun.yml")
        val yaml = buildString {
            appendLine("tunnel:")
            appendLine("  mtu: $TUN_MTU")
            appendLine("  ipv4: $TUN_IPV4")
            appendLine("socks5:")
            appendLine("  port: $activeSocksPort")
            appendLine("  address: 127.0.0.1")
            appendLine("  udp: 'udp'")
            appendLine("  udp-address: 127.0.0.1")
            appendLine("mapdns:")
            appendLine("  address: $MAPDNS_ADDR")
            appendLine("  port: 53")
            appendLine("  network: $MAPDNS_NET")
            appendLine("  netmask: $MAPDNS_MASK")
            appendLine("  cache-size: 10000")
            appendLine("misc:")
            appendLine("  task-stack-size: 294912")
            appendLine("  tcp-buffer-size: 262144")
            appendLine("  tcp-read-write-timeout: 300000")
            appendLine("  udp-read-write-timeout: 60000")
            appendLine("  log-level: warn")
        }
        cfgFile.writeText(yaml)
        appendDiag("[TUN] starting hev-socks5-tunnel fd=$fd socks=127.0.0.1:$activeSocksPort ipv4=$TUN_IPV4 mapdns=$MAPDNS_ADDR")
        val started = runCatching {
            TProxyService.TProxyStartService(cfgFile.absolutePath, fd)
        }.onFailure {
            appendDiag("[TUN] TProxyStartService failed: ${it.message}")
        }.getOrDefault(false)
        tunRunning.set(started)
        appendDiag("[TUN] TProxyStartService result=$started running=${runCatching { TProxyService.TProxyIsRunning() }.getOrDefault(false)}")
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
                val homeDir = initObj.optString("home-dir", workDir().absolutePath)
                val cfgPath = setupObj.optString("config-path", "")
                    .ifBlank { setupObj.optString("path", "") }
                    .ifBlank { File(homeDir, "config.yaml").absolutePath }
                lastConfigPath = cfgPath

                val selectedMap = setupObj.optJSONObject("selected-map")
                if (selectedMap != null && selectedMap.length() > 0) {
                    val firstKey = selectedMap.keys().next()
                    activeGroupName = firstKey
                    activeProxyName = selectedMap.optString(firstKey, "")
                }

                parseRuntimeConfigProxies(File(cfgPath))
                val err = launchWolfShiftCore()
                cb(err)
            } catch (e: Exception) {
                appendDiag("[Core] quickSetup failed: ${e.message}")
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
                        val current = activeProxyName.takeIf { it.isNotBlank() && loadedProxies.containsKey(it) }
                            ?: synchronized(proxyOrder) { proxyOrder.firstOrNull() ?: "" }
                        proxiesObj.put(activeGroupName, JSONObject().apply {
                            put("name", activeGroupName)
                            put("type", "Selector")
                            put("now", current)
                            put("all", allArr)
                            put("udp", true)
                        })
                        resp.put("data", JSONObject().put("proxies", proxiesObj))
                    }

                    "changeProxy" -> {
                        val argObj = runCatching { JSONObject(rawArg?.toString() ?: "{}") }.getOrDefault(JSONObject())
                        val grp = argObj.optString("group-name", activeGroupName)
                        val px = argObj.optString("proxy-name", "")
                        if (grp.isNotBlank()) activeGroupName = grp
                        activeProxyName = px
                        val err = launchWolfShiftCore()
                        resp.put("data", err)
                    }

                    "asyncTestDelay" -> {
                        val argObj = runCatching { JSONObject(rawArg?.toString() ?: "{}") }.getOrDefault(JSONObject())
                        val pxName = argObj.optString("proxy-name", activeProxyName)
                        val timeoutMs = argObj.optInt("timeout", 5000).coerceIn(1000, 15000)
                        val rtt = measureProxyDelay(pxName, timeoutMs)
                        val payload = JSONObject()
                            .put("name", pxName)
                            .put("value", rtt)
                            .toString()
                        resp.put("data", payload)
                    }

                    "getTraffic" -> {
                        resp.put("data", getTraffic(true))
                    }

                    "shutdown" -> {
                        stopTun()
                        stopWolfShiftProcess()
                        resp.put("data", "")
                    }

                    else -> resp.put("data", "")
                }
                cb(resp.toString())
            } catch (e: Exception) {
                cb(JSONObject().put("code", 1).put("data", e.message ?: "error").toString())
            }
        }
    }

    fun getTraffic(onlyStatisticsProxy: Boolean): String {
        val stats = runCatching { TProxyService.TProxyGetStats() }.getOrNull()
        if (stats != null && stats.size >= 4) {
            val tx = stats[1].coerceAtLeast(0L)
            val rx = stats[3].coerceAtLeast(0L)
            val prevRx = lastRxBytes.getAndSet(rx)
            val prevTx = lastTxBytes.getAndSet(tx)
            val downDelta = if (prevRx > 0L) (rx - prevRx).coerceAtLeast(0L) else 0L
            val upDelta = if (prevTx > 0L) (tx - prevTx).coerceAtLeast(0L) else 0L
            return JSONObject().put("up", upDelta).put("down", downDelta).toString()
        }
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
        val stats = runCatching { TProxyService.TProxyGetStats() }.getOrNull()
        if (stats != null && stats.size >= 4) {
            return JSONObject().put("up", stats[1].coerceAtLeast(0L)).put("down", stats[3].coerceAtLeast(0L)).toString()
        }
        val uid = AndroidProcess.myUid()
        val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
        val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
        val totalDown = (rx - baseRxBytes.get()).coerceAtLeast(0L)
        val totalUp = (tx - baseTxBytes.get()).coerceAtLeast(0L)
        return JSONObject().put("up", totalUp).put("down", totalDown).toString()
    }

    private fun unquoteYamlScalar(raw: String): String {
        val t = raw.trim()
        return when {
            t.length >= 2 && t.startsWith("'") && t.endsWith("'") ->
                t.substring(1, t.length - 1).replace("''", "'")
            t.length >= 2 && t.startsWith("\"") && t.endsWith("\"") ->
                t.substring(1, t.length - 1).replace("\\\"", "\"")
            else -> t
        }
    }

    private fun parseYamlProxiesInto(cfgFile: File, target: MutableMap<String, JSONObject>, order: MutableList<String>) {
        if (!cfgFile.exists()) return
        val text = runCatching { cfgFile.readText() }.getOrDefault("")
        Regex("""(?:mixed-port)\s*:\s*(\d+)""").find(text)?.groupValues?.getOrNull(1)?.toIntOrNull()?.let { p ->
            if (p in 1024..65529) {
                activeHttpPort = p
                activeSocksPort = p + 1
            }
        }
        val lines = text.lines()
        var inProxies = false
        var currentObj: JSONObject? = null
        fun flushCurrent() {
            val obj = currentObj ?: return
            val name = obj.optString("name", "").trim()
            val hasEndpoint = obj.optString("raw-uri", "").isNotBlank() || obj.optString("server", "").isNotBlank()
            if (name.isNotEmpty() && hasEndpoint) {
                val existing = target[name]
                if (existing == null || (existing.optString("raw-uri").isBlank() && obj.optString("raw-uri").isNotBlank())) {
                    target[name] = obj
                }
                if (!order.contains(name)) order.add(name)
            }
            currentObj = null
        }

        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            if (rawLine.startsWith("proxies:")) {
                inProxies = true
                continue
            }
            if (inProxies && !rawLine.startsWith(" ") && !rawLine.startsWith("\t") && !trimmed.startsWith("-")) {
                flushCurrent()
                inProxies = false
                continue
            }
            if (!inProxies) continue
            if (trimmed.startsWith("- {") && trimmed.endsWith("}")) {
                flushCurrent()
                runCatching {
                    val obj = JSONObject(trimmed.removePrefix("- ").trim())
                    val name = obj.optString("name", "").trim()
                    if (name.isNotEmpty()) {
                        target[name] = obj
                        if (!order.contains(name)) order.add(name)
                    }
                }
            } else if (trimmed.startsWith("- ")) {
                flushCurrent()
                currentObj = JSONObject()
                val kv = trimmed.removePrefix("- ").trim()
                val idx = kv.indexOf(':')
                if (idx > 0) {
                    currentObj?.put(kv.substring(0, idx).trim(), unquoteYamlScalar(kv.substring(idx + 1)))
                }
            } else if (currentObj != null) {
                val idx = trimmed.indexOf(':')
                if (idx > 0) {
                    val k = trimmed.substring(0, idx).trim()
                    val v = unquoteYamlScalar(trimmed.substring(idx + 1))
                    if (v.isNotEmpty()) currentObj?.put(k, v)
                }
            }
        }
        flushCurrent()
    }

    private fun parseRuntimeConfigProxies(cfgFile: File) {
        loadedProxies.clear()
        val newOrder = mutableListOf<String>()
        parseYamlProxiesInto(cfgFile, loadedProxies, newOrder)
        val siblingProfile = File(cfgFile.parentFile, "service_core_runtime_profile.yaml")
        if (siblingProfile.exists() && siblingProfile.absolutePath != cfgFile.absolutePath) {
            parseYamlProxiesInto(siblingProfile, loadedProxies, newOrder)
        }
        synchronized(proxyOrder) {
            proxyOrder.clear()
            proxyOrder.addAll(newOrder)
        }
        // Keep group names like "WhiteDNS Auto" intact
    }

    private fun launchWolfShiftCore(): String {
        stopWolfShiftProcess()
        val ctx = appContext ?: return "WolfShift context not initialized"
        val bin = resolveWolfCoreBinary()
            ?: return "libwolfcore.so not found in nativeLibraryDir"

        val uid = AndroidProcess.myUid()
        baseRxBytes.set(TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L))
        baseTxBytes.set(TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L))

        val isManualNode = activeProxyName.isNotBlank() && loadedProxies.containsKey(activeProxyName)
        val slowRescueSchemes = setOf("wolffang", "wolfecho", "wolfspark")
        val orderedNames = synchronized(proxyOrder) { proxyOrder.toList() }
        val fastNodes = orderedNames.filter { name ->
            val t = loadedProxies[name]?.optString("type", "")?.lowercase().orEmpty()
            t !in slowRescueSchemes
        }
        val candidates = if (isManualNode) {
            listOf(activeProxyName) + (if (fastNodes.isNotEmpty()) fastNodes else orderedNames).filter { it != activeProxyName }
        } else {
            if (fastNodes.isNotEmpty()) fastNodes else orderedNames
        }

        val uris = JSONArray()
        val schemeSample = mutableListOf<String>()
        for (name in candidates) {
            val p = loadedProxies[name] ?: continue
            val rawUri = p.optString("raw-uri", "").ifBlank { synthesizeUriFromProxy(p) }
            if (rawUri.isNotBlank()) {
                uris.put(rawUri)
                if (schemeSample.size < 5) {
                    schemeSample.add(rawUri.substringBefore("://", "?"))
                }
            }
        }

        if (uris.length() == 0) {
            appendDiag("[WolfShift] ERROR: 0 URIs parsed from $lastConfigPath (loadedProxies=${loadedProxies.size})")
            return "No valid proxy URIs for WolfShift"
        }

        val strategy = if (isManualNode) "manual" else "auto-best"
        val wsReq = JSONObject().apply {
            put("uris", uris)
            put("strategy", strategy)
            put("socks_port", activeSocksPort)
            put("http_port", activeHttpPort)
            put("allow_lan", false)
            put("work_dir", workDir().absolutePath)
            put("native_lib_dir", ctx.applicationInfo.nativeLibraryDir)
            put("probe_interval_sec", 25)
            put("migration_threshold_ms", 650)
            put("routing", JSONObject().apply {
                put("remote_dns", "1.1.1.1,8.8.8.8")
                put("domestic_dns", "1.1.1.1")
                put("bypass_lan", true)
                put("bypass_iran", false)
                put("block_ads", false)
                put("block_malware", false)
                put("sniffing_enabled", true)
            })
        }
        val cfgFile = File(workDir(), "wolfshift-pool.json").apply { writeText(wsReq.toString(2)) }
        appendDiag("[WolfShift] launching strategy=$strategy nodes=${uris.length()} schemes=$schemeSample http=$activeHttpPort socks=$activeSocksPort active=$activeProxyName")

        val pb = ProcessBuilder(listOf(bin.absolutePath, "wolfshift", "-c", cfgFile.absolutePath))
            .directory(ctx.filesDir)
            .redirectErrorStream(true)
        configureWolfCoreEnv(ctx, pb)
        val proc = pb.start()
        wolfCoreProcess = proc
        thread(name = "wolfshift-log", isDaemon = true) {
            runCatching {
                proc.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { appendDiag("[WolfShift] $it") }
                }
            }
        }

        val deadline = System.currentTimeMillis() + 5000L
        var socksUp = false
        var httpUp = false
        while (System.currentTimeMillis() < deadline && proc.isAlive) {
            if (!socksUp) {
                socksUp = runCatching {
                    Socket().use { it.connect(InetSocketAddress("127.0.0.1", activeSocksPort), 150) }
                    true
                }.getOrDefault(false)
            }
            if (!httpUp) {
                httpUp = runCatching {
                    Socket().use { it.connect(InetSocketAddress("127.0.0.1", activeHttpPort), 150) }
                    true
                }.getOrDefault(false)
            }
            if (socksUp && httpUp) {
                appendDiag("[WolfShift] listeners ready http=:$activeHttpPort socks=:$activeSocksPort")
                return ""
            }
            Thread.sleep(80)
        }
        return if (proc.isAlive) {
            appendDiag("[WolfShift] ready partial socksUp=$socksUp httpUp=$httpUp")
            ""
        } else {
            val code = runCatching { proc.exitValue() }.getOrDefault(-1)
            appendDiag("[WolfShift] exited early code=$code")
            "WolfShift exited (code=$code) before opening :$activeHttpPort/:$activeSocksPort"
        }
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
        val sni = p.optString("servername", p.optString("sni", server))
        val net = p.optString("network", "tcp")
        val tls = p.optString("tls", "").equals("true", ignoreCase = true)
        val insecure = if (p.optString("skip-cert-verify", "").equals("true", ignoreCase = true)) "&allowInsecure=1" else ""
        return when (type) {
            "vless" -> {
                val sec = if (p.has("public-key")) "reality&pbk=${p.optString("public-key")}&sid=${p.optString("short-id")}&fp=${p.optString("client-fingerprint", "chrome")}"
                else if (tls) "tls" else "none"
                val flow = p.optString("flow", "").takeIf { it.isNotBlank() }?.let { "&flow=$it" } ?: ""
                val path = p.optString("path", "").takeIf { it.isNotBlank() }?.let { "&path=${java.net.URLEncoder.encode(it, "UTF-8")}" } ?: ""
                "vless://${p.optString("uuid")}@$server:$port?type=$net&security=$sec&sni=$sni$flow$path$insecure#$name"
            }
            "trojan" -> "trojan://${p.optString("password")}@$server:$port?sni=$sni$insecure#$name"
            "hysteria2" -> "hysteria2://${p.optString("password")}@$server:$port?sni=$sni$insecure#$name"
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
            Socket().use { s ->
                s.connect(InetSocketAddress(InetAddress.getByName(host), port), timeoutMs)
            }
            (System.currentTimeMillis() - t0).toInt().coerceAtLeast(1)
        }.getOrDefault(-1)
    }
}
