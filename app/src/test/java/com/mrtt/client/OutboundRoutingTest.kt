package com.mrtt.client

import com.mrtt.client.ui.compileRoutingSelector
import com.mrtt.client.ui.outboundProbeUrl
import com.mrtt.client.ui.parseXrayOutbound
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OutboundRoutingTest {
    @Test
    fun ordinaryDomainsAndAddressesCompileDifferently() {
        assertEquals("*.ru" to false, compileRoutingSelector("*.ru"))
        assertEquals("*.xn--p1ai" to false, compileRoutingSelector("*.рф"))
        assertEquals("*.2ip.io" to false, compileRoutingSelector("2ip.io"))
        assertEquals("2ip.io" to false, compileRoutingSelector("full:2ip.io"))
        assertEquals("*.xn--e1afmkfd.xn--p1ai" to false, compileRoutingSelector("пример.рф"))
        assertEquals("1.1.1.1" to true, compileRoutingSelector("1.1.1.1"))
        assertEquals("192.0.2.0/24" to true, compileRoutingSelector("192.0.2.0/24"))
    }

    @Test
    fun shareLinksProduceTheExpectedXrayProtocols() {
        val vless = parseXrayOutbound("vless://7120d1db-4eb6-4b88-9a9e-c4d0b30696fd@node.example:443?security=tls&type=ws&path=%2Fx#Node")
        val websocket = vless.json.getJSONObject("streamSettings")
        assertEquals("Node", vless.name)
        assertEquals("/x", websocket.getJSONObject("wsSettings").getString("path"))

        val hy2 = parseXrayOutbound("hy2://test%3Apass@node.example:443?sni=cert.example")
        val stream = hy2.json.getJSONObject("streamSettings")
        assertEquals("hysteria", hy2.json.getString("protocol"))
        assertEquals("test:pass", stream.getJSONObject("hysteriaSettings").getString("auth"))
        assertEquals("cert.example", stream.getJSONObject("tlsSettings").getString("serverName"))
        assertNull(outboundProbeUrl("https://user:password@node.example"))
    }
}
