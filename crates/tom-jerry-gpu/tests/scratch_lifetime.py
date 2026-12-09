#!/usr/bin/env python3
"""Check production scratch sizing, reuse and unwind ordering without a CUDA device."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import textwrap

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / "vendor/sppark/msm/pippenger.cuh").read_text()
match = re.search(r"            struct scratch_error_guard \{.*?            \} sync_before_free\{gpu\};", source, re.S)
assert match, "production scratch guard not found"
guard = textwrap.dedent(match.group())
cpp = r'''
#include <cassert>
#include <cstddef>
#include <exception>
#include <initializer_list>
#include <stdexcept>
#include <string>
struct stream_t {
    int* calls;
    bool fail;
    void sync() const { ++*calls; if (fail) throw std::runtime_error("sync failed"); }
};
struct gpu_t {
    static constexpr size_t FLIP_FLOP = 3;
    int calls[3]{};
    stream_t streams[3];
    explicit gpu_t(int fail) : streams{{&calls[0], fail==0}, {&calls[1], fail==1}, {&calls[2], fail==2}} {}
    const stream_t& operator[](size_t i) const { return streams[i]; }
};
struct Scratch {
    gpu_t& gpu;
    bool& destroyed;
    ~Scratch() {
        // Every stream must have been attempted before scratch destruction.
        for (int calls : gpu.calls) assert(calls == (std::uncaught_exceptions() ? 1 : 0));
        destroyed = true;
    }
};
void invoke(gpu_t& gpu, bool& destroyed, bool fail) {
    Scratch d_temp{gpu, destroyed};
__GUARD__
    if (fail) throw std::runtime_error("original launch error");
}
int main() {
    for (bool fail : {false, true}) {
        for (int bad_stream = -1; bad_stream < 3; ++bad_stream) {
            gpu_t gpu(bad_stream);
            bool destroyed = false;
            try { invoke(gpu, destroyed, fail); assert(!fail); }
            catch (const std::runtime_error& e) { assert(fail); assert(std::string(e.what()) == "original launch error"); }
            assert(destroyed);
        }
    }
}
'''.replace("__GUARD__", guard)
# Exercise the production grow-only reservation, including allocation failure.
reservation = source.split('            const size_t needed =', 1)[1].split('            struct scratch_error_guard', 1)[0]
reservation = 'const size_t needed =' + reservation
digits_size = next(line.strip() for line in source.splitlines() if 'size_t digits_sz =' in line)
cache_test = r'''
#include <memory>
#include <cstdint>
constexpr size_t digit_bytes(uint32_t nwins, uint32_t stride) {
    __DIGITS_SIZE__
    return digits_sz;
}
constexpr uint32_t boundary = 1U << 30;  // Four windows reach 2^32 digits.
static_assert(digit_bytes(4, boundary - 32) == (1ULL << 34) - 512);
static_assert(digit_bytes(4, boundary) == (1ULL << 34));
static_assert(digit_bytes(4, boundary + 32) == (1ULL << 34) + 512);
template<class T> struct dev_ptr_t {
    static int allocations, frees;
    size_t length;
    dev_ptr_t(size_t n, const stream_t&) : length(n) {
        if (n == 256) throw std::runtime_error("allocation failure");
        ++allocations;
    }
    ~dev_ptr_t() { ++frees; }
    size_t size() const { return length; }
};
template<class T> int dev_ptr_t<T>::allocations = 0;
template<class T> int dev_ptr_t<T>::frees = 0;
void reserve(std::unique_ptr<dev_ptr_t<uint8_t>>& scratch, gpu_t& gpu, size_t temp_sz) {
    size_t digits_sz = 0, d_point_sz = 0;
__RESERVATION__
}
void cache_test() {
    using Buffer = dev_ptr_t<uint8_t>;
    gpu_t gpu(-1);
    {
        std::unique_ptr<Buffer> scratch;
        reserve(scratch, gpu, 64);
        auto* first = scratch.get();
        reserve(scratch, gpu, 32);
        reserve(scratch, gpu, 64);
        assert(scratch.get() == first && Buffer::allocations == 1);
        reserve(scratch, gpu, 128);
        assert(scratch->size() == 128 && Buffer::allocations == 2 && Buffer::frees == 1);
        auto* grown = scratch.get();
        try { reserve(scratch, gpu, 256); assert(false); }
        catch (const std::runtime_error&) {}
        assert(scratch.get() == grown && scratch->size() == 128);
    }
    assert(Buffer::allocations == Buffer::frees);
}
'''.replace('__RESERVATION__', reservation).replace('__DIGITS_SIZE__', digits_size)
cpp = cpp.replace('int main() {', cache_test + '\nint main() { cache_test();')

with tempfile.TemporaryDirectory(prefix="catd-scratch-lifetime-") as work:
    source_path, binary = Path(work)/"check.cpp", Path(work)/"check"
    source_path.write_text(cpp)
    command = shlex.split(os.environ.get("CXX", "c++")) + [
        "-std=c++17", "-O2", "-g", "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer", str(source_path), "-o", str(binary)]
    subprocess.run(command, check=True)
    subprocess.run([str(binary)], check=True)
print("PASS scratch sizing across 2^32 digits, grow-only reuse, failed-growth ownership and stream cleanup under ASan/UBSan.")
