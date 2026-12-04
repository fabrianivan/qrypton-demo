#!/usr/bin/env bash
# Downloads the official v0.1.0 release artifact from code-alchemica/qrypton,
# verifies its SHA-256 checksum against SHA256SUMS.txt, and benchmarks
# Suite 0x0002 `seal_authenticated` + `open_authenticated` (1 KiB payload)
# across multiple languages calling the identical Rust C ABI!

set -euo pipefail
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/go/bin:$PATH"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REL_DIR="$ROOT/.qrypton-release"
BUILD_DIR="$ROOT/polyglot/build"
mkdir -p "$REL_DIR" "$BUILD_DIR"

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
LIB_DIR="$FFI_DIR/lib"
INC_DIR="$FFI_DIR/include"
LIB_PATH="$LIB_DIR/libqrypton_ffi.dylib"
ITERS="${BENCH_ITERS:-100}"

echo ""
echo "### Cross-Language FFI Benchmark: Suite 0x0002 Signcrypt (Seal + Open, 1 KiB, $ITERS iters)"
echo ""
echo "| Language | Mechanism | Seal+Open p50 | Mean | Throughput | Status |"
echo "| :--- | :--- | ---: | ---: | ---: | :---: |"

# 1. C11
cat > "$BUILD_DIR/bench_c.c" <<'EOF'
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "qrypton.h"

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}
int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 100;
    QryptonRngHandle *rng = NULL;
    QryptonKemSecretKeyHandle *bob = NULL;
    QryptonSigningKeyHandle *alice = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN], vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    assert(qrypton_rng_new(&rng) == QRYPTON_OK);
    assert(qrypton_kem_keypair_generate(rng, &bob, pk) == QRYPTON_OK);
    assert(qrypton_sig_keypair_generate(rng, &alice, vk) == QRYPTON_OK);
    uint8_t msg[1024]; memset(msg, 0x42, sizeof(msg));
    const uint8_t aad[] = "polyglot-bench";
    double *samples = malloc((size_t)iters * sizeof(double));
    double sum = 0.0;
    for (int i = -10; i < iters; i++) {
        double t0 = now_us();
        QryptonBuffer env = {0}, pt = {0};
        assert(qrypton_seal_authenticated(alice, pk, msg, sizeof(msg), aad, sizeof(aad)-1, rng, &env) == QRYPTON_OK);
        assert(qrypton_open_authenticated(vk, bob, env.data, env.len, aad, sizeof(aad)-1, &pt) == QRYPTON_OK);
        assert(pt.len == sizeof(msg));
        qrypton_buffer_free(&env);
        qrypton_buffer_free(&pt);
        double dt = now_us() - t0;
        if (i >= 0) { samples[i] = dt; sum += dt; }
    }
    qsort(samples, (size_t)iters, sizeof(double), cmp_d);
    double p50 = samples[iters / 2], mean = sum / iters;
    printf("| **C11** | Direct C ABI (`libqrypton_ffi`) | %.1f us | %.1f us | %.0f ops/s | PASS |\n",
           p50, mean, 1e6 / p50);
    free(samples);
    qrypton_sig_secret_free(alice); qrypton_kem_secret_free(bob); qrypton_rng_free(rng);
    return 0;
}
EOF
cc -O3 -I"$INC_DIR" "$BUILD_DIR/bench_c.c" -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" -o "$BUILD_DIR/bench_c"
"$BUILD_DIR/bench_c" "$ITERS"

# 2. C++20
cat > "$BUILD_DIR/bench_cpp.cpp" <<'EOF'
#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <numeric>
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
    std::vector<double> samples;
    samples.reserve(iters);
    for (int i = -10; i < iters; ++i) {
        auto t0 = std::chrono::steady_clock::now();
        auto env = qrypton::seal_authenticated(alice, bob.public_key(), msg, aad, rng);
        auto pt = qrypton::open_authenticated(alice.verifying_key(), bob, env, aad);
        assert(pt.size() == msg.size());
        double dt = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        if (i >= 0) samples.push_back(dt);
    }
    std::sort(samples.begin(), samples.end());
    double p50 = samples[samples.size() / 2];
    double mean = std::accumulate(samples.begin(), samples.end(), 0.0) / samples.size();
    std::printf("| **C++20** | Header-only RAII (`qrypton.hpp`) | %.1f us | %.1f us | %.0f ops/s | PASS |\n",
                p50, mean, 1e6 / p50);
    return 0;
}
EOF
c++ -std=c++20 -O3 -I"$INC_DIR" "$BUILD_DIR/bench_cpp.cpp" -L"$LIB_DIR" -lqrypton_ffi -Wl,-rpath,"$LIB_DIR" -o "$BUILD_DIR/bench_cpp"
"$BUILD_DIR/bench_cpp" "$ITERS"

# 3. Python 3 (stdlib ctypes directly against downloaded v0.1.0 dylib)
QRYPTON_LIB_PATH="$LIB_PATH" python3 - "$ITERS" <<'PY'
import ctypes, os, statistics, sys, time
from ctypes import POINTER, Structure, byref, c_int32, c_size_t, c_uint8, c_void_p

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
assert lib.qrypton_rng_new(byref(rng)) == 0
assert lib.qrypton_kem_keypair_generate(rng, byref(bob), pk) == 0
assert lib.qrypton_sig_keypair_generate(rng, byref(alice), vk) == 0

msg, aad = b"\x42" * 1024, b"polyglot-bench"
samples = []
for i in range(-10, iters):
    t0 = time.perf_counter()
    env, pt = QBuf(), QBuf()
    assert lib.qrypton_seal_authenticated(alice, pk, msg, len(msg), aad, len(aad), rng, byref(env)) == 0
    env_b = ctypes.string_at(env.data, env.len)
    lib.qrypton_buffer_free(byref(env))
    assert lib.qrypton_open_authenticated(vk, bob, env_b, len(env_b), aad, len(aad), byref(pt)) == 0
    assert pt.len == len(msg)
    lib.qrypton_buffer_free(byref(pt))
    dt = (time.perf_counter() - t0) * 1e6
    if i >= 0:
        samples.append(dt)

p50, mean = statistics.median(samples), statistics.mean(samples)
print(f"| **Python 3** | Stdlib `ctypes` (`libqrypton_ffi`) | {p50:.1f} us | {mean:.1f} us | {1e6/p50:.0f} ops/s | PASS |")
lib.qrypton_sig_secret_free(alice); lib.qrypton_kem_secret_free(bob); lib.qrypton_rng_free(rng)
PY

# 4. Ruby (stdlib Fiddle directly against downloaded v0.1.0 dylib)
QRYPTON_LIB_PATH="$LIB_PATH" ruby - "$ITERS" <<'RB'
require "fiddle"
require "fiddle/import"
require "fiddle/struct"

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
pk = "\0".b * 1600
vk = "\0".b * 2624
raise unless Q.qrypton_rng_new(rng_p) == 0
rng = rng_p.ptr
raise unless Q.qrypton_kem_keypair_generate(rng, bob_p, pk) == 0
bob = bob_p.ptr
raise unless Q.qrypton_sig_keypair_generate(rng, alice_p, vk) == 0
alice = alice_p.ptr

msg = ("\x42".b * 1024)
aad = "polyglot-bench".b
samples = []
(-10...iters).each do |i|
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  env = Q::QBuf.malloc
  pt = Q::QBuf.malloc
  raise unless Q.qrypton_seal_authenticated(alice, pk, msg, msg.bytesize, aad, aad.bytesize, rng, env.to_ptr) == 0
  env_s = env.data[0, env.len].b
  Q.qrypton_buffer_free(env.to_ptr)
  raise unless Q.qrypton_open_authenticated(vk, bob, env_s, env_s.bytesize, aad, aad.bytesize, pt.to_ptr) == 0
  raise unless pt.len == msg.bytesize
  Q.qrypton_buffer_free(pt.to_ptr)
  Fiddle.free(env.to_ptr); Fiddle.free(pt.to_ptr)
  dt = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1e6
  samples << dt if i >= 0
end
samples.sort!
p50 = samples[samples.size / 2]
mean = samples.sum / samples.size
printf("| **Ruby** | Stdlib `Fiddle` (`libqrypton_ffi`) | %.1f us | %.1f us | %.0f ops/s | PASS |\n", p50, mean, 1e6 / p50)
Q.qrypton_sig_secret_free(alice); Q.qrypton_kem_secret_free(bob); Q.qrypton_rng_free(rng)
Fiddle.free(rng_p); Fiddle.free(bob_p); Fiddle.free(alice_p)
RB

# 5. Go (cgo against downloaded v0.1.0 dylib)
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
	"sort"
	"strconv"
	"time"
	"unsafe"
)

func main() {
	iters := 100
	if len(os.Args) > 1 {
		if n, err := strconv.Atoi(os.Args[1]); err == nil { iters = n }
	}
	var rng *C.QryptonRngHandle
	var bob *C.QryptonKemSecretKeyHandle
	var alice *C.QryptonSigningKeyHandle
	var pk [C.QRYPTON_KEM_PUBLIC_KEY_LEN]byte
	var vk [C.QRYPTON_SIG_VERIFYING_KEY_LEN]byte
	if C.qrypton_rng_new(&rng) != 0 { panic("rng") }
	defer C.qrypton_rng_free(rng)
	if C.qrypton_kem_keypair_generate(rng, &bob, (*C.uint8_t)(unsafe.Pointer(&pk[0]))) != 0 { panic("kem") }
	defer C.qrypton_kem_secret_free(bob)
	if C.qrypton_sig_keypair_generate(rng, &alice, (*C.uint8_t)(unsafe.Pointer(&vk[0]))) != 0 { panic("sig") }
	defer C.qrypton_sig_secret_free(alice)

	msg := make([]byte, 1024)
	for i := range msg { msg[i] = 0x42 }
	aad := []byte("polyglot-bench")
	samples := make([]float64, 0, iters)
	sum := 0.0
	for i := -10; i < iters; i++ {
		t0 := time.Now()
		var env, pt C.QryptonBuffer
		if C.qrypton_seal_authenticated(alice, (*C.uint8_t)(unsafe.Pointer(&pk[0])), (*C.uint8_t)(unsafe.Pointer(&msg[0])), C.size_t(len(msg)), (*C.uint8_t)(unsafe.Pointer(&aad[0])), C.size_t(len(aad)), rng, &env) != 0 { panic("seal") }
		envGo := C.GoBytes(unsafe.Pointer(env.data), C.int(env.len))
		C.qrypton_buffer_free(&env)
		if C.qrypton_open_authenticated((*C.uint8_t)(unsafe.Pointer(&vk[0])), bob, (*C.uint8_t)(unsafe.Pointer(&envGo[0])), C.size_t(len(envGo)), (*C.uint8_t)(unsafe.Pointer(&aad[0])), C.size_t(len(aad)), &pt) != 0 { panic("open") }
		if int(pt.len) != len(msg) { panic("len") }
		C.qrypton_buffer_free(&pt)
		dt := float64(time.Since(t0).Nanoseconds()) / 1e3
		if i >= 0 { samples = append(samples, dt); sum += dt }
	}
	sort.Float64s(samples)
	p50 := samples[len(samples)/2]
	mean := sum / float64(len(samples))
	fmt.Printf("| **Go** | \`cgo\` (\`libqrypton_ffi\`) | %.1f us | %.1f us | %.0f ops/s | PASS |\n", p50, mean, 1e6/p50)
}
EOF
(cd "$BUILD_DIR/gobench" && go run . "$ITERS")
