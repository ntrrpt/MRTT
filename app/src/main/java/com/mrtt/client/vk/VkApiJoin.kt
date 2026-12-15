package com.mrtt.client

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.TimeUnit

internal object VkApiJoin {
    private const val API_VERSION = "5.275"
    private const val OK_APP_KEY = "CGMMEJLGDIHBABABA"
    private const val DEFAULT_OK_ENDPOINT = "https://calls.okcdn.ru/fb.do"

    private val client = OkHttpClient.Builder()
        .followRedirects(false)
        .callTimeout(5, TimeUnit.SECONDS)
        .build()

    suspend fun join(context: Context, clean: String, token: String): VkTurnCreds? {
        return try {
            val ua = android.webkit.WebSettings.getDefaultUserAgent(context.applicationContext)

            val callTokenResp = post(
                "https://api.vk.ru/method/messages.getCallToken?v=$API_VERSION",
                FormBody.Builder().add("access_token", token).build(),
                ua,
            )
            val callResp = callTokenResp.optJSONObject("response") ?: error("getCallToken: нет response")
            val callToken = callResp.optString("token").ifBlank { error("getCallToken: нет token") }
            val endpoint = okEndpoint(callResp.optString("api_base_url"))

            val sessionData = JSONObject()
                .put("version", 3)
                .put("device_id", deviceId(context, clean))
                .put("client_version", 1.1)
                .put("client_type", "SDK_JS")
                .put("auth_token", callToken)
                .toString()
            val login = post(
                endpoint,
                FormBody.Builder()
                    .add("session_data", sessionData)
                    .add("method", "auth.anonymLogin")
                    .add("format", "JSON")
                    .add("application_key", OK_APP_KEY)
                    .build(),
                ua,
            )
            val sessionKey = login.optString("session_key").ifBlank { error("anonymLogin: нет session_key") }

            val joined = post(
                endpoint,
                FormBody.Builder()
                    .add("joinLink", clean)
                    .add("isVideo", "false")
                    .add("protocolVersion", "5")
                    .add("capabilities", "2F7F")
                    .add("method", "vchat.joinConversationByLink")
                    .add("format", "JSON")
                    .add("application_key", OK_APP_KEY)
                    .add("session_key", sessionKey)
                    .build(),
                ua,
            )
            parseTurn(joined.optJSONObject("turn_server")) ?: error("join: нет turn_server")
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
    }

    private fun deviceId(context: Context, hash: String): String {
        val androidId = android.provider.Settings.Secure.getString(
            context.contentResolver,
            android.provider.Settings.Secure.ANDROID_ID,
        ) ?: "unknown"
        return UUID.nameUUIDFromBytes("mrtt:$androidId:$hash".toByteArray()).toString()
    }

    /** Адрес из VK принимает данные сессии, поэтому используем только HTTPS-узлы VK Calls. */
    internal fun okEndpoint(apiBaseUrl: String): String {
        val uri = runCatching { java.net.URI(apiBaseUrl) }.getOrNull()
        val host = uri?.host?.lowercase().orEmpty()
        val trusted = host == "ok.ru" || host.endsWith(".ok.ru") ||
            host == "okcdn.ru" || host.endsWith(".okcdn.ru")
        return if (uri?.scheme == "https" && trusted && uri.rawUserInfo == null &&
            uri.rawQuery == null && uri.rawFragment == null && (uri.port == -1 || uri.port == 443) &&
            (uri.rawPath.isEmpty() || uri.rawPath == "/" || uri.rawPath == "/fb.do")) {
            "https://$host/fb.do"
        } else DEFAULT_OK_ENDPOINT
    }

    // Вызывающие бывают на Main: синхронный execute() там падал с
    // NetworkOnMainThreadException, ошибка глоталась, и вход шёл через WebView.
    private suspend fun post(url: String, body: FormBody, ua: String): JSONObject = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        val request = Request.Builder()
            .url(url)
            .header("User-Agent", ua)
            .header("Origin", "https://vk.ru")
            .header("Referer", "https://vk.ru/")
            .post(body)
            .build()
        client.newCall(request).execute().use { response ->
            check(response.isSuccessful) { "VK HTTP ${response.code}" }
            JSONObject(response.body?.string().orEmpty())
        }
    }

    private fun parseTurn(ts: JSONObject?): VkTurnCreds? {
        ts ?: return null
        val user = ts.optString("username")
        val pass = ts.optString("credential").ifBlank { ts.optString("password") }
        val urls = buildList {
            ts.optJSONArray("urls")?.let { arr -> for (i in 0 until arr.length()) arr.optString(i).takeIf { it.isNotBlank() }?.let(::add) }
            ts.optString("url").takeIf { it.isNotBlank() }?.let(::add)
        }
        if (user.isBlank() || pass.isBlank() || urls.isEmpty()) return null
        return VkTurnCreds(user, pass, urls)
    }
}
