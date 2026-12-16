/*
 * Frida Hook: 拦截 macOS CCKeyDerivationPBKDF，捕获微信 SQLCipher 的派生密钥。
 *
 * 原理：微信 4.1.9+ 不在内存保留成型密钥，但每次开库都必须调用系统函数
 *       CCKeyDerivationPBKDF(algorithm, password, passwordLen, salt, saltLen,
 *                            prf, rounds, derivedKey, derivedKeyLen)
 *       来"现磨"密钥。我们在其 onLeave 时读出 derivedKey 缓冲区 = 明文密钥。
 *
 * 该函数导出于 libSystem / libcommonCrypto.dylib。
 */
"use strict";

// SQLCipher4 的 KDF 轮数（微信固定用 256000），用于过滤无关调用
var EXPECT_ROUNDS = 256000;
var KEY_LEN_EXPECT = 32; // AES-256

// frida 17.x：Module.findExportByName 已废弃，改用 getGlobalExportByName
var f = null;
try { f = Module.getGlobalExportByName("CCKeyDerivationPBKDF"); } catch (e) {}
if (f === null || f === undefined) {
    try { f = Module.findGlobalExportByName("CCKeyDerivationPBKDF"); } catch (e) {}
}

if (f === null || f === undefined) {
    console.log("[FRIDA][ERR] 未找到 CCKeyDerivationPBKDF 符号");
} else {
    console.log("[FRIDA] hook CCKeyDerivationPBKDF @ " + f);
    var seen = {};
    Interceptor.attach(f, {
        onEnter: function (args) {
            // 参数索引（cdecl / arm64 前8个走寄存器，Frida 已抽象为 args[]）
            // 0:algorithm 1:password 2:passwordLen 3:salt 4:saltLen
            // 5:prf 6:rounds 7:derivedKey 8:derivedKeyLen
            this.rounds = args[6].toInt32();
            this.derivedKey = args[7];
            this.derivedKeyLen = args[8].toInt32();
            this.saltPtr = args[3];
            this.saltLen = args[4].toInt32();
        },
        onLeave: function (retval) {
            try {
                if (this.rounds !== EXPECT_ROUNDS) return;
                if (this.derivedKeyLen !== KEY_LEN_EXPECT) return;
                if (this.derivedKey.isNull()) return;
                var key = this.derivedKey.readByteArray(this.derivedKeyLen);
                var salt = null;
                if (!this.saltPtr.isNull() && this.saltLen > 0) {
                    salt = this.saltPtr.readByteArray(this.saltLen);
                }
                var kh = bytesToHex(key);
                var sh = salt ? bytesToHex(salt) : "";
                if (seen[kh]) return; // 去重
                seen[kh] = true;
                send({ type: "KEY", key: kh, salt: sh, rounds: this.rounds });
                console.log("[FRIDA][KEY] " + kh + "  salt=" + sh);
            } catch (e) {
                console.log("[FRIDA][EX] " + e);
            }
        }
    });
}

function bytesToHex(ab) {
    var u = new Uint8Array(ab);
    var s = "";
    for (var i = 0; i < u.length; i++) {
        var h = u[i].toString(16);
        if (h.length < 2) h = "0" + h;
        s += h;
    }
    return s;
}
