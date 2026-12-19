#!/bin/bash
set -e
mkdir -p app/src/main/java/com/jingluo/tunnel

cat > settings.gradle.kts << 'FILE_EOF'
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "JingluoTunnel"
include(":app")
FILE_EOF

cat > build.gradle.kts << 'FILE_EOF'
plugins {
    id("com.android.application") version "8.5.2" apply false
    id("org.jetbrains.kotlin.android") version "1.9.25" apply false
}
FILE_EOF

cat > gradle.properties << 'FILE_EOF'
org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8
android.useAndroidX=true
kotlin.code.style=official
FILE_EOF

cat > app/build.gradle.kts << 'FILE_EOF'
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.jingluo.tunnel"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.jingluo.tunnel"
        minSdk = 24
        targetSdk = 34
        versionCode = 1
        versionName = "1.0.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
}
FILE_EOF

cat > app/src/main/AndroidManifest.xml << 'FILE_EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE" />

    <application
        android:allowBackup="true"
        android:label="鲸萝隧道"
        android:supportsRtl="true"
        android:theme="@style/Theme.AppCompat.Light.NoActionBar">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <service
            android:name=".TunnelVpnService"
            android:exported="false"
            android:permission="android.permission.BIND_VPN_SERVICE"
            android:foregroundServiceType="specialUse">
            <intent-filter>
                <action android:name="android.net.VpnService" />
            </intent-filter>
            <property
                android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
                android:value="vpn_tunnel" />
        </service>
    </application>
</manifest>
FILE_EOF

cat > app/src/main/java/com/jingluo/tunnel/ProxyEngine.kt << 'FILE_EOF'
package com.jingluo.tunnel

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object ProxyEngine {
    const val KEY_LEN = 32
    const val SALT_LEN = 32
    const val NONCE_LEN = 12
    const val TAG_BITS = 128

    fun evpBytesToKey(password: String, keyLen: Int): ByteArray {
        val md5 = MessageDigest.getInstance("MD5")
        val pass = password.toByteArray(Charsets.UTF_8)
        var prev = ByteArray(0)
        val out = ByteArrayOutputStream()
        while (out.size() < keyLen) {
            md5.reset()
            md5.update(prev)
            md5.update(pass)
            prev = md5.digest()
            out.write(prev)
        }
        return out.toByteArray().copyOf(keyLen)
    }

    fun hkdfSha1(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(salt, "HmacSHA1"))
        val prk = mac.doFinal(ikm)
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            mac.init(SecretKeySpec(prk, "HmacSHA1"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun incrementNonce(nonce: ByteArray) {
        for (i in nonce.indices) {
            nonce[i] = (nonce[i] + 1).toByte()
            if (nonce[i] != 0.toByte()) break
        }
    }

    fun isIpv4(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        return parts.all { val n = it.toIntOrNull(); n != null && n in 0..255 }
    }

    fun buildAddressHeader(host: String, port: Int): ByteArray {
        val out = ByteArrayOutputStream()
        if (isIpv4(host)) {
            out.write(0x01)
            out.write(InetAddress.getByName(host).address)
        } else {
            out.write(0x03)
            val domain = host.toByteArray(Charsets.UTF_8)
            out.write(domain.size)
            out.write(domain)
        }
        out.write((port shr 8) and 0xFF)
        out.write(port and 0xFF)
        return out.toByteArray()
    }

    class AeadOutputStream(
        private val out: OutputStream,
        private val key: ByteArray
    ) {
        private val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        private val nonce = ByteArray(NONCE_LEN)
        private val keySpec: SecretKeySpec

        init {
            val salt = ByteArray(SALT_LEN)
            java.security.SecureRandom().nextBytes(salt)
            out.write(salt)
            out.flush()
            val subkey = hkdfSha1(key, salt, "ss-subkey".toByteArray(Charsets.UTF_8), KEY_LEN)
            keySpec = SecretKeySpec(subkey, "AES")
        }

        @Synchronized
        fun writeChunk(data: ByteArray) {
            if (data.isEmpty()) return
            val lenBytes = byteArrayOf(((data.size shr 8) and 0xFF).toByte(), (data.size and 0xFF).toByte())
            out.write(encrypt(lenBytes))
            incrementNonce(nonce)
            out.write(encrypt(data))
            incrementNonce(nonce)
            out.flush()
        }

        private fun encrypt(plain: ByteArray): ByteArray {
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, nonce))
            return cipher.doFinal(plain)
        }
    }

    class AeadInputStream(
        input: InputStream,
        private val key: ByteArray
    ) {
        private val din = DataInputStream(input)
        private val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        private val nonce = ByteArray(NONCE_LEN)
        private val keySpec: SecretKeySpec

        init {
            val salt = ByteArray(SALT_LEN)
            din.readFully(salt)
            val subkey = hkdfSha1(key, salt, "ss-subkey".toByteArray(Charsets.UTF_8), KEY_LEN)
            keySpec = SecretKeySpec(subkey, "AES")
        }

        fun readChunk(): ByteArray {
            val lenEnc = ByteArray(2 + TAG_BITS / 8)
            din.readFully(lenEnc)
            val lenPlain = decrypt(lenEnc)
            incrementNonce(nonce)
            val len = ((lenPlain[0].toInt() and 0xFF) shl 8) or (lenPlain[1].toInt() and 0xFF)
            val bodyEnc = ByteArray(len + TAG_BITS / 8)
            din.readFully(bodyEnc)
            val body = decrypt(bodyEnc)
            incrementNonce(nonce)
            return body
        }

        private fun decrypt(cipherText: ByteArray): ByteArray {
            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, nonce))
            return cipher.doFinal(cipherText)
        }
    }

    class TunnelConnection(
        val socket: Socket,
        val input: AeadInputStream,
        val output: AeadOutputStream
    ) {
        fun close() {
            try { socket.close() } catch (_: Exception) {}
        }
    }

    fun connect(proxyHost: String, proxyPort: Int, password: String, dstHost: String, dstPort: Int): TunnelConnection {
        val masterKey = evpBytesToKey(password, KEY_LEN)
        val socket = Socket()
        socket.connect(InetSocketAddress(proxyHost, proxyPort), 8000)
        socket.soTimeout = 0
        val aeadOut = AeadOutputStream(socket.getOutputStream(), masterKey)
        val aeadIn = AeadInputStream(socket.getInputStream(), masterKey)
        val header = buildAddressHeader(dstHost, dstPort)
        aeadOut.writeChunk(header)
        return TunnelConnection(socket, aeadIn, aeadOut)
    }
}
FILE_EOF

cat > app/src/main/java/com/jingluo/tunnel/TunnelVpnService.kt << 'FILE_EOF'
package com.jingluo.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class TunnelVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "com.jingluo.tunnel.CONNECT"
        const val ACTION_DISCONNECT = "com.jingluo.tunnel.DISCONNECT"
        const val EXTRA_HOST = "host"
        const val EXTRA_PORT = "port"
        const val EXTRA_PASSWORD = "password"
        co
        sed -i 's/RECEIVER_NOT_EXPORTED/Context.RECEIVER_NOT_EXPORTED/g' app/src/main/java/com/jingluo/tunnel/MainActivity.kt
sed -i 's/import android.content.pm.ServiceInfo/import android.content.pm.ServiceInfo\nimport android.app.Service/' app/src/main/java/com/jingluo/tunnel/TunnelVpnService.kt
sed -i 's/stopForeground(STOP_FOREGROUND_REMOVE)/stopForeground(Service.STOP_FOREGROUND_REMOVE)/g' app/src/main/java/com/jingluo/tunnel/TunnelVpnService.kt
