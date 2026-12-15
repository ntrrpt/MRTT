// SPDX-License-Identifier: GPL-3.0-only
package com.mrtt.client

import java.io.ByteArrayOutputStream

/**
 * Кадры веб-клиента MAX (wss://api.oneme.ru/websocket, двоичные сообщения):
 * заголовок 10 байт — версия 10, cmd, seq (2 байта), opcode (2 байта), флаг,
 * длина тела (3 байта), — затем тело в msgpack. Флаг ≠ 0 значит, что тело
 * сжато блоком LZ4 (флаг — степень сжатия). Тот же формат разбирает сервер
 * (server/max_transport.go).
 */
internal object MaxFrames {
    class Frame(val cmd: Int, val seq: Int, val opcode: Int, val payload: Map<String, Any?>)

    /** Заголовок кадра без разбора тела. */
    class Header(val cmd: Int, val seq: Int, val opcode: Int)

    /** Команда кадра: 0 — запрос/уведомление от сервера MAX, 1 — ответ, 3 — отказ. */
    const val CMD_PUSH = 0

    /**
     * Читает только заголовок. Уведомления MAX (новые сообщения, набор текста,
     * статусы) приходят в ту же сессию, их тело разбирать незачем: раньше каждое
     * разбиралось целиком, и сжатое zstd уведомление о сообщении, написанном
     * пользователем в своём клиенте MAX, обрывало получение TURN.
     */
    fun header(frame: ByteArray): Header? {
        if (frame.size < 10 || frame[0].toInt() != 10) return null
        return Header(frame[1].u(), (frame[2].u() shl 8) or frame[3].u(), (frame[4].u() shl 8) or frame[5].u())
    }

    fun encode(seq: Int, opcode: Int, payload: Map<String, Any?>): ByteArray {
        val body = ByteArrayOutputStream().also { pack(it, payload) }.toByteArray()
        require(body.size < 1 shl 24)
        val header = byteArrayOf(10, 0, (seq shr 8).toByte(), seq.toByte(), (opcode shr 8).toByte(), opcode.toByte(), 0,
            (body.size shr 16).toByte(), (body.size shr 8).toByte(), body.size.toByte())
        return header + body
    }

    fun decode(frame: ByteArray): Frame {
        require(frame.size >= 10 && frame[0].toInt() == 10) { "Некорректный кадр MAX" }
        val length = (frame[7].u() shl 16) or (frame[8].u() shl 8) or frame[9].u()
        require(frame.size >= 10 + length) { "Обрезанный кадр MAX" }
        var body = frame.copyOfRange(10, 10 + length)
        val flag = frame[6].u()
        if (body.isNotEmpty() && flag != 0) {
            require(flag != 0xff) { "Сжатие кадра MAX не поддерживается" }
            body = lz4Block(body, maxOf(body.size * flag, 64), MAX_DECODED)
        }
        @Suppress("UNCHECKED_CAST")
        val payload = if (body.isEmpty()) emptyMap() else (Reader(body).value() as? Map<String, Any?>).orEmpty()
        return Frame(frame[1].u(), (frame[2].u() shl 8) or frame[3].u(), (frame[4].u() shl 8) or frame[5].u(), payload)
    }

    private const val MAX_DECODED = 8 shl 20
    private fun Byte.u() = toInt() and 0xff

    // ─── msgpack: только то, что шлёт и получает вход MAX ───

    private fun pack(out: ByteArrayOutputStream, value: Any?) {
        when (value) {
            null -> out.write(0xc0)
            is Boolean -> out.write(if (value) 0xc3 else 0xc2)
            is Int -> packLong(out, value.toLong())
            is Long -> packLong(out, value)
            is String -> {
                val bytes = value.toByteArray(Charsets.UTF_8)
                when {
                    bytes.size < 32 -> out.write(0xa0 or bytes.size)
                    bytes.size < 256 -> { out.write(0xd9); out.write(bytes.size) }
                    bytes.size < 65536 -> { out.write(0xda); writeBE(out, bytes.size.toLong(), 2) }
                    else -> { out.write(0xdb); writeBE(out, bytes.size.toLong(), 4) }
                }
                out.write(bytes)
            }
            is Map<*, *> -> {
                when {
                    value.size < 16 -> out.write(0x80 or value.size)
                    value.size < 65536 -> { out.write(0xde); writeBE(out, value.size.toLong(), 2) }
                    else -> { out.write(0xdf); writeBE(out, value.size.toLong(), 4) }
                }
                for ((key, item) in value) { pack(out, key.toString()); pack(out, item) }
            }
            else -> throw IllegalArgumentException("msgpack: ${value::class.java.simpleName}")
        }
    }

    private fun packLong(out: ByteArrayOutputStream, value: Long) {
        when {
            value in 0..127 -> out.write(value.toInt())
            value in -32..-1 -> out.write(value.toInt() and 0xff)
            value in Int.MIN_VALUE..Int.MAX_VALUE -> { out.write(0xd2); writeBE(out, value, 4) }
            else -> { out.write(0xd3); writeBE(out, value, 8) }
        }
    }

    private fun writeBE(out: ByteArrayOutputStream, value: Long, bytes: Int) {
        for (shift in (bytes - 1) downTo 0) out.write(((value shr (shift * 8)) and 0xff).toInt())
    }

    /** Разбор msgpack; ключи карт — строки (числовые ключи MAX приводятся к строке), расширения — null. */
    private class Reader(private val data: ByteArray) {
        private var pos = 0
        private fun byte(): Int = data[pos++].toInt() and 0xff
        private fun bytes(n: Int): ByteArray {
            require(n >= 0 && pos + n <= data.size) { "msgpack: обрыв данных" }
            return data.copyOfRange(pos, pos + n).also { pos += n }
        }
        private fun uint(n: Int): Long { var v = 0L; repeat(n) { v = (v shl 8) or byte().toLong() }; return v }
        private fun sint(n: Int): Long = uint(n).let { v -> if (n < 8) (v shl (64 - n * 8)) shr (64 - n * 8) else v }
        private fun str(n: Int) = String(bytes(n), Charsets.UTF_8)
        private fun map(n: Int): Map<String, Any?> = LinkedHashMap<String, Any?>().also { m -> repeat(n) { m[value().toString()] = value() } }
        private fun array(n: Int): List<Any?> = List(n) { value() }
        private fun ext(n: Int): Any? { byte(); bytes(n); return null }

        fun value(): Any? {
            val c = byte()
            return when {
                c <= 0x7f -> c.toLong()
                c in 0x80..0x8f -> map(c and 0x0f)
                c in 0x90..0x9f -> array(c and 0x0f)
                c in 0xa0..0xbf -> str(c and 0x1f)
                c >= 0xe0 -> (c - 256).toLong()
                else -> when (c) {
                    0xc0 -> null
                    0xc2 -> false
                    0xc3 -> true
                    0xc4 -> bytes(uint(1).toInt())
                    0xc5 -> bytes(uint(2).toInt())
                    0xc6 -> bytes(uint(4).toInt())
                    0xc7 -> ext(uint(1).toInt())
                    0xc8 -> ext(uint(2).toInt())
                    0xc9 -> ext(uint(4).toInt())
                    0xca -> java.lang.Float.intBitsToFloat(uint(4).toInt()).toDouble()
                    0xcb -> java.lang.Double.longBitsToDouble(uint(8))
                    0xcc -> uint(1)
                    0xcd -> uint(2)
                    0xce -> uint(4)
                    0xcf -> uint(8)
                    0xd0 -> sint(1)
                    0xd1 -> sint(2)
                    0xd2 -> sint(4)
                    0xd3 -> sint(8)
                    0xd4 -> ext(1)
                    0xd5 -> ext(2)
                    0xd6 -> ext(4)
                    0xd7 -> ext(8)
                    0xd8 -> ext(16)
                    0xd9 -> str(uint(1).toInt())
                    0xda -> str(uint(2).toInt())
                    0xdb -> str(uint(4).toInt())
                    0xdc -> array(uint(2).toInt())
                    0xdd -> array(uint(4).toInt())
                    0xde -> map(uint(2).toInt())
                    0xdf -> map(uint(4).toInt())
                    else -> throw IllegalArgumentException("msgpack: код 0x${c.toString(16)}")
                }
            }
        }
    }

    // ─── LZ4: распаковка одного блока без заголовка кадра ───

    fun lz4Block(src: ByteArray, sizeHint: Int, limit: Int): ByteArray {
        val out = ByteArrayOutputStream(sizeHint.coerceAtMost(limit))
        var buffer = ByteArray(0)
        var produced = 0
        fun ensure(extra: Int) {
            require(produced + extra <= limit) { "LZ4: слишком большой ответ" }
            if (produced + extra > buffer.size) buffer = buffer.copyOf(maxOf(buffer.size * 2, produced + extra, 256))
        }
        var i = 0
        while (i < src.size) {
            val token = src[i++].toInt() and 0xff
            var literals = token ushr 4
            if (literals == 15) do { val b = src[i++].toInt() and 0xff; literals += b } while (b == 255)
            require(i + literals <= src.size) { "LZ4: литералы за пределами блока" }
            ensure(literals)
            System.arraycopy(src, i, buffer, produced, literals)
            produced += literals
            i += literals
            if (i >= src.size) break
            val offset = (src[i].toInt() and 0xff) or ((src[i + 1].toInt() and 0xff) shl 8)
            i += 2
            require(offset in 1..produced) { "LZ4: неверное смещение" }
            var match = (token and 0x0f) + 4
            if ((token and 0x0f) == 15) do { val b = src[i++].toInt() and 0xff; match += b } while (b == 255)
            ensure(match)
            // Копия побайтно: участки могут перекрываться (повторы).
            for (k in 0 until match) buffer[produced + k] = buffer[produced - offset + k]
            produced += match
        }
        out.write(buffer, 0, produced)
        return out.toByteArray()
    }
}
