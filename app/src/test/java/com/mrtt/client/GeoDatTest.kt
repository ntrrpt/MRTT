package com.mrtt.client

import org.junit.Assert.assertEquals
import org.junit.Test

class GeoDatTest {
    @Test
    fun distinguishesMissingAndOversizedCategories() {
        val db = byteArrayOf(10, 14, 10, 2, 82, 85, 18, 8, 10, 4, 10, 8, 0, 0, 16, 16)
        assertEquals(null, GeoDat.entries(db, GeoKind.IP, "absent", 1))
        val failure = runCatching { GeoDat.entries(db, GeoKind.IP, "ru", 0) }.exceptionOrNull()
        assertEquals("Категория ru содержит больше 0 записей", failure?.message)
    }

    @Test
    fun readsIpv4CategoryAndNetwork() {
        val db = byteArrayOf(10, 14, 10, 2, 82, 85, 18, 8, 10, 4, 10, 8, 0, 0, 16, 16)
        assertEquals(setOf("ru"), GeoDat.tags(db))
        assertEquals(listOf("10.8.0.0/16"), GeoDat.entries(db, GeoKind.IP, "ru", 10))
    }

    @Test
    fun distinguishesDomainSuffixAndExact() {
        val host = "example.org".toByteArray()
        val entry = byteArrayOf(8, 2, 18, host.size.toByte()) + host
        val list = byteArrayOf(10, 2, 82, 85, 18, entry.size.toByte()) + entry
        val db = byteArrayOf(10, list.size.toByte()) + list
        assertEquals(listOf("*.example.org"), GeoDat.entries(db, GeoKind.SITE, "ru", 10))
    }
}
