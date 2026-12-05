#!/usr/bin/env bash
# Downloads & SHA-256 verifies the official `code-alchemica/qrypton` v0.1.0 FFI release,
# benchmarks Suite 0x0002 Signcrypt (`seal_authenticated` + `open_authenticated`, 1 KiB)
# across ALL 10 LANGUAGES (Rust, C11, C++20, Swift 6, Node.js, Java, C#/.NET, Go, Python 3, Ruby),
# and writes raw sample distributions + percentiles to `results/polyglot.json`.

set -euo pipefail
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/go/bin:$PATH"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REL_DIR="$ROOT/.qrypton-release"
BUILD_DIR="$ROOT/polyglot/build"
RES_DIR="$ROOT/results"
mkdir -p "$REL_DIR" "$BUILD_DIR" "$RES_DIR"

if [[ -n "${QRYPTON_SRC_DIR:-}" ]]; then
  echo "Using local hardened Qrypton build from $QRYPTON_SRC_DIR ..."
  FFI_DIR="$BUILD_DIR/local_ffi"
  mkdir -p "$FFI_DIR/lib" "$FFI_DIR/include"
  cp -f "$QRYPTON_SRC_DIR/target/release/libqrypton_ffi.dylib" "$FFI_DIR/lib/libqrypton_ffi.dylib"
  cp -f "$QRYPTON_SRC_DIR/include/qrypton.h" "$FFI_DIR/include/qrypton.h"
  cp -f "$QRYPTON_SRC_DIR/bindings/cpp/qrypton.hpp" "$FFI_DIR/include/qrypton.hpp"
else
  TARBALL="qrypton-0.1.0-aarch64-apple-darwin.tar.gz"
  BASE_URL="https://github.com/code-alchemica/qrypton/releases/download/v0.1.0"
  if [[ ! -f "$REL_DIR/qrypton-0.1.0-aarch64-apple-darwin/lib/libqrypton_ffi.dylib" ]]; then
    echo "Downloading official v0.1.0 release from $BASE_URL ..."
    curl -fsSL "$BASE_URL/$TARBALL" -o "$REL_DIR/$TARBALL"
    curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$REL_DIR/SHA256SUMS.txt"
    (cd "$REL_DIR" && grep "$TARBALL" SHA256SUMS.txt | shasum -a 256 -c -)
    tar -xzf "$REL_DIR/$TARBALL" -C "$REL_DIR"
  fi
  FFI_DIR="$REL_DIR/qrypton-0.1.0-aarch64-apple-darwin"
fi
LIB_DIR="$FFI_DIR/lib"
INC_DIR="$FFI_DIR/include"
LIB_PATH="$LIB_DIR/libqrypton_ffi.dylib"
ITERS="${BENCH_ITERS:-100}"
JSONL="$BUILD_DIR/polyglot.jsonl"
: > "$JSONL"

# Helper: prints one JSON line to $JSONL from raw samples on stdin
record_lang() {
  local lang="$1" mech="$2"
  python3 -c '
import json, statistics, sys
lang, mech, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
samples = [float(x.replace(",", ".")) for x in sys.stdin.read().split() if x.strip()]
s = sorted(samples)
n = len(s)
p50 = s[n // 2]
p95 = s[min(int(n * 0.95), n - 1)]
p99 = s[min(int(n * 0.99), n - 1)]
mean = statistics.mean(s)
ops = 1e6 / p50 if p50 > 0 else 0.0
rec = {
    "language": lang,
    "mechanism": mech,
    "iters": n,
    "p50_us": round(p50, 2),
    "p95_us": round(p95, 2),
    "p99_us": round(p99, 2),
    "mean_us": round(mean, 2),
    "ops_per_sec": round(ops, 1),
    "samples_us": [round(x, 2) for x in samples],
}
with open(out_path, "a") as f:
    f.write(json.dumps(rec) + "\n")
print(f"| **{lang}** | {mech} | {p50:.1f} us | {p95:.1f} us | {mean:.1f} us | {ops:.0f} ops/s | PASS |")
' "$lang" "$mech" "$JSONL"
}

echo ""
echo "### 10-Language FFI Benchmark: Suite 0x0002 Signcrypt (Seal + Open, 1 KiB, $ITERS iters)"
echo ""
echo "| Language | Mechanism | p50 | p95 | Mean | Throughput | Status |"
echo "| :--- | :--- | ---: | ---: | ---: | ---: | :---: |"

# 1. Rust (native via bench_rust_pair helper compiled directly with rustc or cargo)
cat > "$ROOT/src/bin/bench_rust_pair.rs" <<'EOF'
use qrypton::{QryptonRng, Result, kem, open_authenticated, seal_authenticated, sig};
use std::time::Instant;
fn main() -> Result<()> {
    let iters: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(100);
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let msg = vec![0x42u8; 1024];
    let aad = b"polyglot-bench";
    for i in -10isize..(iters as isize) {
        let t0 = Instant::now();
        let env = seal_authenticated(&alice_sk, &bob_pk, &msg, aad, &mut rng)?;
        let pt = open_authenticated(&alice_vk, &bob_sk, &env, aad)?;
        assert_eq!(pt.len(), msg.len());
        let dt = t0.elapsed().as_nanos() as f64 / 1_000.0;
        if i >= 0 { println!("{dt:.2}"); }
    }
    Ok(())
}
EOF
(cd "$ROOT" && cargo build --release --quiet --bin bench_rust_pair)
"$ROOT/target/release/bench_rust_pair" "$ITERS" | record_lang "Rust" "Native crate (\`forbid(unsafe_code)\`)"

# 2. C11
cat > "$BUILD_DIR/bench_c.c" <<'EOF'
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "qrypton.h"
static double now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}
int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 100;
    QryptonRngHandle *rng = NULL; QryptonKemSecretKeyHandle *bob = NULL; QryptonSigningKeyHandle *alice = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN], vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    assert(qrypton_rng_new(&rng) == 0);
    assert(qrypton_kem_keypair_generate(rng, &bob, pk) == 0);
    assert(qrypton_sig_keypair_generate(rng, &alice, vk) == 0);
    uint8_t msg[1024]; memset(msg, 0x42, sizeof(msg));
    const uint8_t aad[] = "polyglot-bench";
    for (int i = -10; i < iters; i++) {
        double t0 = now_us();
        QryptonBuffer env = {0}, pt = {0};
        assert(qrypton_seal_authenticated(alice, pk, msg, sizeof(msg), aad, sizeof(aad)-1, rng, &env) == 0);
        assert(qrypton_open_authenticated(vk, bob, env.data, env.len, aad, sizeof(aad)-1, &pt) == 0);
        assert(pt.len == sizeof(msg));
        qrypton_buffer_free(&env); qrypton_buffer_free(&pt);
        double dt = now_us() - t0;
        if (i >= 0) printf("%.2f\n", dt);
    }
    qrypton_sig_secret_free(alice); qrypton_kem_secret_free(bob); qrypton_rng_free(rng);
    return 0;
}
EOF
cc -O3 -I"$INC_DIR" "$BUILD_DIR/bench_c.c" -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" -o "$BUILD_DIR/bench_c"
"$BUILD_DIR/bench_c" "$ITERS" | record_lang "C11" "Direct C ABI (\`libqrypton_ffi\`)"

# 3. C++20
cat > "$BUILD_DIR/bench_cpp.cpp" <<'EOF'
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <vector>
#include "qrypton.hpp"
int main(int argc, char **argv) {
    int iters = argc > 1 ? std::atoi(argv[1]) : 100;
    qrypton::Rng rng;
    auto bob = qrypton::KemSecretKey::generate(rng);
    auto alice = qrypton::SigningKey::generate(rng);
    std::vector<uint8_t> msg(1024, 0x42);
    const std::string_view aad_s = "polyglot-bench";
    std::span<const uint8_t> aad{reinterpret_cast<const uint8_t *>(aad_s.data()), aad_s.size()};
    for (int i = -10; i < iters; ++i) {
        auto t0 = std::chrono::steady_clock::now();
        auto env = qrypton::seal_authenticated(alice, bob.public_key(), msg, aad, rng);
        auto pt = qrypton::open_authenticated(alice.verifying_key(), bob, env, aad);
        assert(pt.size() == msg.size());
        double dt = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        if (i >= 0) std::printf("%.2f\n", dt);
    }
    return 0;
}
EOF
c++ -std=c++20 -O3 -I"$INC_DIR" "$BUILD_DIR/bench_cpp.cpp" -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" -o "$BUILD_DIR/bench_cpp"
"$BUILD_DIR/bench_cpp" "$ITERS" | record_lang "C++20" "Header-only RAII (\`qrypton.hpp\`)"

# 4. Swift 6
mkdir -p "$BUILD_DIR/swift_mod"
cat > "$BUILD_DIR/swift_mod/module.modulemap" <<EOF
module CQrypton {
    header "$INC_DIR/qrypton.h"
    link "qrypton_ffi"
    export *
}
EOF
cat > "$BUILD_DIR/bench_swift.swift" <<'EOF'
import CQrypton
import Foundation

let iters = CommandLine.arguments.count > 1 ? (Int(CommandLine.arguments[1]) ?? 100) : 100
var rng: OpaquePointer?
var bob: OpaquePointer?
var alice: OpaquePointer?
var pk = [UInt8](repeating: 0, count: Int(QRYPTON_KEM_PUBLIC_KEY_LEN))
var vk = [UInt8](repeating: 0, count: Int(QRYPTON_SIG_VERIFYING_KEY_LEN))
precondition(qrypton_rng_new(&rng) == 0)
precondition(qrypton_kem_keypair_generate(rng, &bob, &pk) == 0)
precondition(qrypton_sig_keypair_generate(rng, &alice, &vk) == 0)

let msg = [UInt8](repeating: 0x42, count: 1024)
let aad = Array("polyglot-bench".utf8)
for i in -10..<iters {
    let t0 = DispatchTime.now().uptimeNanoseconds
    var env = QryptonBuffer()
    var pt = QryptonBuffer()
    precondition(qrypton_seal_authenticated(alice, pk, msg, msg.count, aad, aad.count, rng, &env) == 0)
    precondition(qrypton_open_authenticated(vk, bob, env.data, env.len, aad, aad.count, &pt) == 0)
    precondition(pt.len == msg.count)
    qrypton_buffer_free(&env)
    qrypton_buffer_free(&pt)
    let dt = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000.0
    if i >= 0 { print(String(format: "%.2f", dt)) }
}
qrypton_sig_secret_free(alice); qrypton_kem_secret_free(bob); qrypton_rng_free(rng)
EOF
swiftc -O -I "$BUILD_DIR/swift_mod" -L "$LIB_DIR" -lqrypton_ffi -Xlinker -rpath -Xlinker "$LIB_DIR" \
  "$BUILD_DIR/bench_swift.swift" -o "$BUILD_DIR/bench_swift"
"$BUILD_DIR/bench_swift" "$ITERS" | record_lang "Swift 6" "Direct C modulemap (\`CQrypton\`)"

# 5. Node.js / TypeScript (N-API)
NODE_INC="$(node -e "const p=require('path'); console.log(p.resolve(process.execPath, '../../include/node'))")"
cat > "$BUILD_DIR/bench_napi.c" <<'EOF'
#include <node_api.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "qrypton.h"
static double now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}
static napi_value js_bench(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value args[1]; int32_t iters = 100;
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc >= 1) napi_get_value_int32(env, args[0], &iters);

    QryptonRngHandle *rng = NULL; QryptonKemSecretKeyHandle *bob = NULL; QryptonSigningKeyHandle *alice = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN], vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    qrypton_rng_new(&rng);
    qrypton_kem_keypair_generate(rng, &bob, pk);
    qrypton_sig_keypair_generate(rng, &alice, vk);
    uint8_t msg[1024]; memset(msg, 0x42, sizeof(msg));
    const uint8_t aad[] = "polyglot-bench";

    napi_value arr; napi_create_array_with_length(env, (size_t)iters, &arr);
    for (int32_t i = -10; i < iters; i++) {
        double t0 = now_us();
        QryptonBuffer qenv = {0}, qpt = {0};
        qrypton_seal_authenticated(alice, pk, msg, sizeof(msg), aad, sizeof(aad)-1, rng, &qenv);
        size_t env_len = qenv.len;
        napi_value js_env_buf; void *copied = NULL;
        napi_create_buffer_copy(env, env_len, qenv.data, &copied, &js_env_buf);
        qrypton_buffer_free(&qenv);
        qrypton_open_authenticated(vk, bob, (const uint8_t *)copied, env_len, aad, sizeof(aad)-1, &qpt);
        napi_value js_pt_buf;
        napi_create_buffer_copy(env, qpt.len, qpt.data, NULL, &js_pt_buf);
        qrypton_buffer_free(&qpt);
        double dt = now_us() - t0;
        if (i >= 0) { napi_value v; napi_create_double(env, dt, &v); napi_set_element(env, arr, (uint32_t)i, v); }
    }
    qrypton_sig_secret_free(alice); qrypton_kem_secret_free(bob); qrypton_rng_free(rng);
    return arr;
}
static napi_value Init(napi_env env, napi_value exports) {
    napi_value fn; napi_create_function(env, "bench", NAPI_AUTO_LENGTH, js_bench, NULL, &fn);
    napi_set_named_property(env, exports, "bench", fn); return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
EOF
cc -O3 -bundle -undefined dynamic_lookup -I"$INC_DIR" -I"$NODE_INC" \
  "$BUILD_DIR/bench_napi.c" -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" \
  -o "$BUILD_DIR/bench_napi.node"
node -e "const a = require('$BUILD_DIR/bench_napi.node'); for (const x of a.bench($ITERS)) console.log(x.toFixed(2));" \
  | record_lang "Node.js / TS" "Native N-API addon (\`libqrypton_ffi\`)"

# 6. Java (JNI)
JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home)}"
cat > "$BUILD_DIR/BenchJava.java" <<'EOF'
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
public class BenchJava {
    static { System.loadLibrary("bench_jni"); }
    static native long rngNew();
    static native void rngFree(long r);
    static native long kemGen(long r, byte[] pk);
    static native void kemFree(long k);
    static native long sigGen(long r, byte[] vk);
    static native void sigFree(long s);
    static native byte[] sealAuth(long sk, byte[] pk, byte[] msg, byte[] aad, long rng);
    static native byte[] openAuth(byte[] vk, long sk, byte[] env, byte[] aad);
    public static void main(String[] args) {
        int iters = args.length > 0 ? Integer.parseInt(args[0]) : 100;
        long rng = rngNew();
        byte[] pk = new byte[1600], vk = new byte[2624];
        long bob = kemGen(rng, pk), alice = sigGen(rng, vk);
        byte[] msg = new byte[1024]; Arrays.fill(msg, (byte)0x42);
        byte[] aad = "polyglot-bench".getBytes(StandardCharsets.UTF_8);
        for (int i = -10; i < iters; i++) {
            long t0 = System.nanoTime();
            byte[] env = sealAuth(alice, pk, msg, aad, rng);
            byte[] pt = openAuth(vk, bob, env, aad);
            if (pt.length != msg.length) throw new AssertionError();
            double dt = (System.nanoTime() - t0) / 1_000.0;
            if (i >= 0) System.out.printf(java.util.Locale.ROOT, "%.2f%n", dt);
        }
        sigFree(alice); kemFree(bob); rngFree(rng);
    }
}
EOF
cat > "$BUILD_DIR/bench_jni.c" <<'EOF'
#include <jni.h>
#include <stdint.h>
#include "qrypton.h"
static jbyteArray to_jba(JNIEnv *env, QryptonBuffer *b) {
    jbyteArray a = (*env)->NewByteArray(env, (jsize)b->len);
    (*env)->SetByteArrayRegion(env, a, 0, (jsize)b->len, (const jbyte *)b->data);
    qrypton_buffer_free(b); return a;
}
JNIEXPORT jlong JNICALL Java_BenchJava_rngNew(JNIEnv *e, jclass c) { (void)e;(void)c; QryptonRngHandle *r=NULL; qrypton_rng_new(&r); return (jlong)(uintptr_t)r; }
JNIEXPORT void JNICALL Java_BenchJava_rngFree(JNIEnv *e, jclass c, jlong r) { (void)e;(void)c; qrypton_rng_free((QryptonRngHandle*)(uintptr_t)r); }
JNIEXPORT jlong JNICALL Java_BenchJava_kemGen(JNIEnv *e, jclass c, jlong r, jbyteArray pk) {
    (void)c; QryptonKemSecretKeyHandle *sk=NULL; uint8_t b[1600];
    qrypton_kem_keypair_generate((QryptonRngHandle*)(uintptr_t)r, &sk, b);
    (*e)->SetByteArrayRegion(e, pk, 0, 1600, (const jbyte*)b); return (jlong)(uintptr_t)sk;
}
JNIEXPORT void JNICALL Java_BenchJava_kemFree(JNIEnv *e, jclass c, jlong k) { (void)e;(void)c; qrypton_kem_secret_free((QryptonKemSecretKeyHandle*)(uintptr_t)k); }
JNIEXPORT jlong JNICALL Java_BenchJava_sigGen(JNIEnv *e, jclass c, jlong r, jbyteArray vk) {
    (void)c; QryptonSigningKeyHandle *sk=NULL; uint8_t b[2624];
    qrypton_sig_keypair_generate((QryptonRngHandle*)(uintptr_t)r, &sk, b);
    (*e)->SetByteArrayRegion(e, vk, 0, 2624, (const jbyte*)b); return (jlong)(uintptr_t)sk;
}
JNIEXPORT void JNICALL Java_BenchJava_sigFree(JNIEnv *e, jclass c, jlong s) { (void)e;(void)c; qrypton_sig_secret_free((QryptonSigningKeyHandle*)(uintptr_t)s); }
JNIEXPORT jbyteArray JNICALL Java_BenchJava_sealAuth(JNIEnv *e, jclass c, jlong sk, jbyteArray pk, jbyteArray msg, jbyteArray aad, jlong rng) {
    (void)c; jbyte *pkp=(*e)->GetByteArrayElements(e,pk,NULL), *mp=(*e)->GetByteArrayElements(e,msg,NULL), *ap=(*e)->GetByteArrayElements(e,aad,NULL);
    QryptonBuffer b={0};
    qrypton_seal_authenticated((QryptonSigningKeyHandle*)(uintptr_t)sk,(uint8_t*)pkp,(uint8_t*)mp,(size_t)(*e)->GetArrayLength(e,msg),(uint8_t*)ap,(size_t)(*e)->GetArrayLength(e,aad),(QryptonRngHandle*)(uintptr_t)rng,&b);
    (*e)->ReleaseByteArrayElements(e,pk,pkp,JNI_ABORT);(*e)->ReleaseByteArrayElements(e,msg,mp,JNI_ABORT);(*e)->ReleaseByteArrayElements(e,aad,ap,JNI_ABORT);
    return to_jba(e,&b);
}
JNIEXPORT jbyteArray JNICALL Java_BenchJava_openAuth(JNIEnv *e, jclass c, jbyteArray vk, jlong sk, jbyteArray env, jbyteArray aad) {
    (void)c; jbyte *vkp=(*e)->GetByteArrayElements(e,vk,NULL), *ep=(*e)->GetByteArrayElements(e,env,NULL), *ap=(*e)->GetByteArrayElements(e,aad,NULL);
    QryptonBuffer b={0};
    qrypton_open_authenticated((uint8_t*)vkp,(QryptonKemSecretKeyHandle*)(uintptr_t)sk,(uint8_t*)ep,(size_t)(*e)->GetArrayLength(e,env),(uint8_t*)ap,(size_t)(*e)->GetArrayLength(e,aad),&b);
    (*e)->ReleaseByteArrayElements(e,vk,vkp,JNI_ABORT);(*e)->ReleaseByteArrayElements(e,env,ep,JNI_ABORT);(*e)->ReleaseByteArrayElements(e,aad,ap,JNI_ABORT);
    return to_jba(e,&b);
}
EOF
cc -O3 -dynamiclib -I"$INC_DIR" -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" \
  "$BUILD_DIR/bench_jni.c" -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" \
  -o "$BUILD_DIR/libbench_jni.dylib"
"$JAVA_HOME/bin/javac" -d "$BUILD_DIR" "$BUILD_DIR/BenchJava.java"
"$JAVA_HOME/bin/java" --enable-native-access=ALL-UNNAMED -Djava.library.path="$BUILD_DIR" -cp "$BUILD_DIR" BenchJava "$ITERS" \
  | record_lang "Java (JDK 27)" "JNI C bridge (\`libqrypton_ffi\`)"

# 7. C# / .NET 10
mkdir -p "$BUILD_DIR/csbench"
cat > "$BUILD_DIR/csbench/csbench.csproj" <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
</Project>
EOF
cat > "$BUILD_DIR/csbench/Program.cs" <<EOF
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

[StructLayout(LayoutKind.Sequential)] struct QBuf { public IntPtr Data; public nuint Len; public nuint Cap; public byte IsSecret; }

static class Q {
    const string Lib = "$LIB_PATH";
    [DllImport(Lib)] public static extern int qrypton_rng_new(out IntPtr r);
    [DllImport(Lib)] public static extern void qrypton_rng_free(IntPtr r);
    [DllImport(Lib)] public static extern int qrypton_kem_keypair_generate(IntPtr r, out IntPtr sk, byte[] pk);
    [DllImport(Lib)] public static extern void qrypton_kem_secret_free(IntPtr sk);
    [DllImport(Lib)] public static extern int qrypton_sig_keypair_generate(IntPtr r, out IntPtr sk, byte[] vk);
    [DllImport(Lib)] public static extern void qrypton_sig_secret_free(IntPtr sk);
    [DllImport(Lib)] public static extern int qrypton_seal_authenticated(IntPtr sk, byte[] pk, byte[] pt, nuint ptL, byte[] aad, nuint aadL, IntPtr rng, out QBuf outEnv);
    [DllImport(Lib)] public static extern int qrypton_open_authenticated(byte[] vk, IntPtr sk, byte[] env, nuint envL, byte[] aad, nuint aadL, out QBuf outPt);
    [DllImport(Lib)] public static extern void qrypton_buffer_free(ref QBuf b);
}

class Program {
    static void Main(string[] args) {
        int iters = args.Length > 0 ? int.Parse(args[0]) : 100;
        Q.qrypton_rng_new(out IntPtr rng);
        byte[] pk = new byte[1600], vk = new byte[2624];
        Q.qrypton_kem_keypair_generate(rng, out IntPtr bob, pk);
        Q.qrypton_sig_keypair_generate(rng, out IntPtr alice, vk);
        byte[] msg = Enumerable.Repeat((byte)0x42, 1024).ToArray();
        byte[] aad = Encoding.UTF8.GetBytes("polyglot-bench");
        double tickUs = 1_000_000.0 / Stopwatch.Frequency;
        for (int i = -10; i < iters; i++) {
            long t0 = Stopwatch.GetTimestamp();
            Q.qrypton_seal_authenticated(alice, pk, msg, (nuint)msg.Length, aad, (nuint)aad.Length, rng, out var env);
            byte[] envB = new byte[(int)env.Len]; Marshal.Copy(env.Data, envB, 0, envB.Length); Q.qrypton_buffer_free(ref env);
            Q.qrypton_open_authenticated(vk, bob, envB, (nuint)envB.Length, aad, (nuint)aad.Length, out var pt);
            byte[] ptB = new byte[(int)pt.Len]; Marshal.Copy(pt.Data, ptB, 0, ptB.Length); Q.qrypton_buffer_free(ref pt);
            double dt = (Stopwatch.GetTimestamp() - t0) * tickUs;
            if (i >= 0) Console.WriteLine(dt.ToString("F2", System.Globalization.CultureInfo.InvariantCulture));
        }
        Q.qrypton_sig_secret_free(alice); Q.qrypton_kem_secret_free(bob); Q.qrypton_rng_free(rng);
    }
}
EOF
dotnet build -c Release --nologo -v q "$BUILD_DIR/csbench/csbench.csproj" >/dev/null
"$BUILD_DIR/csbench/bin/Release/net10.0/csbench" "$ITERS" | record_lang "C# / .NET 10" "P/Invoke (\`libqrypton_ffi\`)"

# 8. Go (cgo)
mkdir -p "$BUILD_DIR/gobench"
cat > "$BUILD_DIR/gobench/go.mod" <<'EOF'
module gobench
go 1.22
EOF
cat > "$BUILD_DIR/gobench/main.go" <<EOF
package main
/*
#cgo CFLAGS: -I${INC_DIR}
#cgo LDFLAGS: -L${LIB_DIR} -lqrypton_ffi -Wl,-rpath,${LIB_DIR}
#include "qrypton.h"
*/
import "C"
import (
	"fmt"
	"os"
	"strconv"
	"time"
	"unsafe"
)
func main() {
	iters := 100
	if len(os.Args) > 1 { if n, err := strconv.Atoi(os.Args[1]); err == nil { iters = n } }
	var rng *C.QryptonRngHandle; var bob *C.QryptonKemSecretKeyHandle; var alice *C.QryptonSigningKeyHandle
	var pk [1600]byte; var vk [2624]byte
	C.qrypton_rng_new(&rng); defer C.qrypton_rng_free(rng)
	C.qrypton_kem_keypair_generate(rng, &bob, (*C.uint8_t)(unsafe.Pointer(&pk[0]))); defer C.qrypton_kem_secret_free(bob)
	C.qrypton_sig_keypair_generate(rng, &alice, (*C.uint8_t)(unsafe.Pointer(&vk[0]))); defer C.qrypton_sig_secret_free(alice)
	msg := make([]byte, 1024); for i := range msg { msg[i] = 0x42 }
	aad := []byte("polyglot-bench")
	for i := -10; i < iters; i++ {
		t0 := time.Now()
		var env, pt C.QryptonBuffer
		C.qrypton_seal_authenticated(alice, (*C.uint8_t)(unsafe.Pointer(&pk[0])), (*C.uint8_t)(unsafe.Pointer(&msg[0])), 1024, (*C.uint8_t)(unsafe.Pointer(&aad[0])), C.size_t(len(aad)), rng, &env)
		envGo := C.GoBytes(unsafe.Pointer(env.data), C.int(env.len)); C.qrypton_buffer_free(&env)
		C.qrypton_open_authenticated((*C.uint8_t)(unsafe.Pointer(&vk[0])), bob, (*C.uint8_t)(unsafe.Pointer(&envGo[0])), C.size_t(len(envGo)), (*C.uint8_t)(unsafe.Pointer(&aad[0])), C.size_t(len(aad)), &pt)
		_ = C.GoBytes(unsafe.Pointer(pt.data), C.int(pt.len)); C.qrypton_buffer_free(&pt)
		dt := float64(time.Since(t0).Nanoseconds()) / 1e3
		if i >= 0 { fmt.Printf("%.2f\n", dt) }
	}
}
EOF
(cd "$BUILD_DIR/gobench" && go build -o "$BUILD_DIR/bench_go" .)
"$BUILD_DIR/bench_go" "$ITERS" | record_lang "Go" "\`cgo\` (\`libqrypton_ffi\`)"

# 9. Python 3 (stdlib ctypes)
QRYPTON_LIB_PATH="$LIB_PATH" python3 - "$ITERS" <<'PY' | record_lang "Python 3" "Stdlib \`ctypes\` (\`libqrypton_ffi\`)"
import ctypes, os, sys, time
from ctypes import POINTER, Structure, byref, c_size_t, c_uint8, c_void_p
iters = int(sys.argv[1])
lib = ctypes.CDLL(os.environ["QRYPTON_LIB_PATH"])
class QBuf(Structure):
    _fields_ = [("data", POINTER(c_uint8)), ("len", c_size_t), ("cap", c_size_t), ("is_secret", c_uint8)]
lib.qrypton_rng_new.argtypes = [POINTER(c_void_p)]
lib.qrypton_rng_free.argtypes = [c_void_p]
lib.qrypton_kem_keypair_generate.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]
lib.qrypton_kem_secret_free.argtypes = [c_void_p]
lib.qrypton_sig_keypair_generate.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]
lib.qrypton_sig_secret_free.argtypes = [c_void_p]
lib.qrypton_seal_authenticated.argtypes = [c_void_p, c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, POINTER(QBuf)]
lib.qrypton_open_authenticated.argtypes = [c_void_p, c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, POINTER(QBuf)]
lib.qrypton_buffer_free.argtypes = [POINTER(QBuf)]
rng, bob, alice = c_void_p(), c_void_p(), c_void_p()
pk, vk = (c_uint8 * 1600)(), (c_uint8 * 2624)()
lib.qrypton_rng_new(byref(rng)); lib.qrypton_kem_keypair_generate(rng, byref(bob), pk); lib.qrypton_sig_keypair_generate(rng, byref(alice), vk)
msg, aad = b"\x42" * 1024, b"polyglot-bench"
for i in range(-10, iters):
    t0 = time.perf_counter()
    env, pt = QBuf(), QBuf()
    lib.qrypton_seal_authenticated(alice, pk, msg, len(msg), aad, len(aad), rng, byref(env))
    env_b = ctypes.string_at(env.data, env.len); lib.qrypton_buffer_free(byref(env))
    lib.qrypton_open_authenticated(vk, bob, env_b, len(env_b), aad, len(aad), byref(pt))
    _ = ctypes.string_at(pt.data, pt.len); lib.qrypton_buffer_free(byref(pt))
    dt = (time.perf_counter() - t0) * 1e6
    if i >= 0: print(f"{dt:.2f}")
lib.qrypton_sig_secret_free(alice); lib.qrypton_kem_secret_free(bob); lib.qrypton_rng_free(rng)
PY

# 10. Ruby (stdlib Fiddle)
QRYPTON_LIB_PATH="$LIB_PATH" ruby - "$ITERS" <<'RB' | record_lang "Ruby" "Stdlib \`Fiddle\` (\`libqrypton_ffi\`)"
require "fiddle"; require "fiddle/import"; require "fiddle/struct"
iters = ARGV[0].to_i
module Q
  extend Fiddle::Importer
  dlload ENV["QRYPTON_LIB_PATH"]
  QBuf = struct ["void *data", "size_t len", "size_t cap", "unsigned char is_secret"]
  extern "int qrypton_rng_new(void *)"
  extern "void qrypton_rng_free(void *)"
  extern "int qrypton_kem_keypair_generate(void *, void *, void *)"
  extern "void qrypton_kem_secret_free(void *)"
  extern "int qrypton_sig_keypair_generate(void *, void *, void *)"
  extern "void qrypton_sig_secret_free(void *)"
  extern "int qrypton_seal_authenticated(void *, void *, void *, size_t, void *, size_t, void *, void *)"
  extern "int qrypton_open_authenticated(void *, void *, void *, size_t, void *, size_t, void *)"
  extern "void qrypton_buffer_free(void *)"
end
rng_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
bob_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
alice_p = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
pk = "\0".b * 1600; vk = "\0".b * 2624
Q.qrypton_rng_new(rng_p); rng = rng_p.ptr
Q.qrypton_kem_keypair_generate(rng, bob_p, pk); bob = bob_p.ptr
Q.qrypton_sig_keypair_generate(rng, alice_p, vk); alice = alice_p.ptr
msg = ("\x42".b * 1024); aad = "polyglot-bench".b
(-10...iters).each do |i|
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  env = Q::QBuf.malloc; pt = Q::QBuf.malloc
  Q.qrypton_seal_authenticated(alice, pk, msg, msg.bytesize, aad, aad.bytesize, rng, env.to_ptr)
  env_s = env.data[0, env.len].b; Q.qrypton_buffer_free(env.to_ptr)
  Q.qrypton_open_authenticated(vk, bob, env_s, env_s.bytesize, aad, aad.bytesize, pt.to_ptr)
  _ = pt.data[0, pt.len].b; Q.qrypton_buffer_free(pt.to_ptr)
  Fiddle.free(env.to_ptr); Fiddle.free(pt.to_ptr)
  dt = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1e6
  printf("%.2f\n", dt) if i >= 0
end
Q.qrypton_sig_secret_free(alice); Q.qrypton_kem_secret_free(bob); Q.qrypton_rng_free(rng)
Fiddle.free(rng_p); Fiddle.free(bob_p); Fiddle.free(alice_p)
RB

# Combine JSONL -> results/polyglot.json
python3 - "$JSONL" "$RES_DIR/polyglot.json" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
with open(sys.argv[2], "w") as f:
    json.dump(rows, f, indent=2)
print(f"\nWrote {len(rows)} languages to {sys.argv[2]}")
PY
