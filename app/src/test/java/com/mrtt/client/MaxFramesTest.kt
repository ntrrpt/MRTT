// SPDX-License-Identifier: GPL-3.0-only
package com.mrtt.client

import org.junit.Assert.*
import org.junit.Test

class MaxFramesTest {
    private fun hex(text: String) = ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    @Test
    fun decodesLz4LoginReplyBuiltByTheServerLibraries() {
        // Кадр собран Go-библиотеками сервера (msgpack v5 + lz4 v4): сжатый ответ LOGIN
        // с числовыми ключами карт и 64-битным числом, как присылает MAX.
        val frame = MaxFrames.decode(hex("0a0100020013030000a3f21985a5746f6b656ead746f6b656e2d726f7461746564aa746f6b656e417474727381a54c4f47494e81270012ab2700f21b6c6f67696ea5636861747382d3fffffffffbc2abb8a567726f7570d3000000000000000593c3c0cb400c0d00ff21a770726f66696c6582a26964d30020000000000001a46e616d65a8d0a2d0b5d181d182a770616464696e67da012c78780200ff0ae07878787878787878787878787878"))
        assertEquals(1, frame.cmd)
        assertEquals(2, frame.seq)
        assertEquals(19, frame.opcode)
        assertEquals("token-rotated", frame.payload["token"])
        @Suppress("UNCHECKED_CAST")
        val login = (frame.payload["tokenAttrs"] as Map<String, Any?>)["LOGIN"] as Map<String, Any?>
        assertEquals("token-login", login["token"])
        @Suppress("UNCHECKED_CAST")
        val chats = frame.payload["chats"] as Map<String, Any?>
        assertEquals("group", chats["-71128136"])
        @Suppress("UNCHECKED_CAST")
        assertEquals(9007199254740993L, (frame.payload["profile"] as Map<String, Any?>)["id"])
    }

    @Test
    fun encodedInitRoundTripsAndKeepsTheHeader() {
        val bytes = MaxFrames.encode(1, 6, mapOf("deviceId" to "device", "clientSessionId" to 1796285662000L,
            "userAgent" to mapOf("deviceType" to "WEB", "isPwa" to false)))
        assertEquals(listOf<Byte>(10, 0, 0, 1, 0, 6, 0), bytes.take(7))
        val frame = MaxFrames.decode(bytes)
        assertEquals(6, frame.opcode)
        assertEquals("device", frame.payload["deviceId"])
        assertEquals(1796285662000L, frame.payload["clientSessionId"])
        @Suppress("UNCHECKED_CAST")
        assertEquals(false, (frame.payload["userAgent"] as Map<String, Any?>)["isPwa"])
    }

    @Test
    fun extensionValuesAreSkippedNotFatal() {
        // {"id": ext8 тип 1 (bigint MAX), "ok": true}
        val body = hex("82a26964d701000000000000002aa26f6bc3")
        val frame = MaxFrames.decode(byteArrayOf(10, 1, 0, 3, 0, 19, 0, 0, 0, body.size.toByte()) + body)
        assertNull(frame.payload["id"])
        assertEquals(true, frame.payload["ok"])
    }

    @Test
    fun pushHeaderIsReadWithoutDecodingItsBody() {
        // Уведомление о сообщении (cmd 0, opcode 128) со сжатием zstd: тело не
        // разбирается, иначе привязка MAX падала, когда пользователь писал в чатах.
        val push = byteArrayOf(10, 0, 0, 7, 0, 128.toByte(), 0xff.toByte(), 0, 0, 4, 1, 2, 3, 4)
        val head = MaxFrames.header(push)!!
        assertEquals(MaxFrames.CMD_PUSH, head.cmd)
        assertEquals(7, head.seq)
        assertEquals(128, head.opcode)
        assertThrows(IllegalArgumentException::class.java) { MaxFrames.decode(push) }
        assertNull(MaxFrames.header(byteArrayOf(9, 1, 0)))
    }
}
