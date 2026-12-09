#include <cuda_runtime.h>
#include <algorithm>
#include <array>
#include <climits>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>

#include "fields.hpp"
#include <ec/jacobian_t.hpp>
#include <ec/xyzz_t.hpp>
#include "ipa_fold.cuh"
#define SPPARK_DONT_INSTANTIATE_TEMPLATES
#define MSM_NTHREADS 128
#include <msm/pippenger.cuh>

constexpr unsigned CHUNK_BITS = 32;
// Unsigned 32-bit chunks need one zero top bit for signed Booth recoding.
// Keep zero-padded scalar storage for the window extractor.
struct ChunkScalar {
    uint32_t limbs[8];
    static constexpr unsigned int nbits = CHUNK_BITS + 1;
    static constexpr unsigned int bit_length() { return nbits; }
    __host__ __device__ uint32_t operator[](size_t i) const { return limbs[i]; }
    __device__ void from() {}
    __device__ uint32_t abs() const { return 0; }
};
static_assert(sizeof(ChunkScalar) == 32, "zero-extended chunk storage");

template<unsigned Chunks>
__global__ void expand_scalar_chunks(ChunkScalar* expanded, const uint32_t* input, size_t count) {
#ifdef __CUDA_ARCH__
    const size_t i = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i < count) {
        for (unsigned int j = 0; j < Chunks; ++j) {
            ChunkScalar chunk{};
            chunk.limbs[0] = input[Chunks*i + j];
            expanded[Chunks*i + j] = chunk;
        }
    }
#endif
}

template<class Bucket, class Field>
__global__ void precompute_shifted_bases(typename Bucket::affine_t* expanded,
                                       const typename Bucket::affine_t* input, size_t count) {
#ifdef __CUDA_ARCH__
    constexpr unsigned Chunks = sizeof(Field) / sizeof(uint32_t);
    using Affine = typename Bucket::affine_t;
    const size_t i = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    // The inverse uses paired-lane shuffles: padding lanes must normalize too.
    const Affine base = i < count ? input[i] : Affine(Field::one(1), Field::one(1));
    Bucket shifted;
    shifted = base;
    if (i < count) expanded[Chunks*i] = base;
    for (unsigned int j = 1; j < Chunks; ++j) {
        for (unsigned int bit = 0; bit < CHUNK_BITS; ++bit) { Bucket copy = shifted; shifted.add(copy); }
        const Affine affine = shifted;
        if (i < count) expanded[Chunks*i + j] = affine;
    }
#endif
}

template __global__ void breakdown<ChunkScalar>(vec2d_t<uint32_t>, const ChunkScalar[], size_t, uint32_t, uint32_t, bool);
template __global__ void expand_scalar_chunks<8>(ChunkScalar*, const uint32_t*, size_t);
template __global__ void expand_scalar_chunks<12>(ChunkScalar*, const uint32_t*, size_t);

// Each original Tom-384 scalar expands to twelve 32-bit chunks.
template<>
constexpr unsigned large_bucket_threads<xyzz_t<tom384_t, tom384_t, &tom384_a>>(size_t expanded) {
    return expanded >= (1u << 17) * 12 ? 128 : 32;
}

#define INSTANTIATE_MSM_KERNELS(Curve, Field, A) \
    using Curve##_bucket = xyzz_t<Field, Field, A>; \
    using Curve##_affine = Curve##_bucket::affine_t; \
    template __global__ void accumulate<Curve##_bucket, Curve##_affine::mem_t>(Curve##_bucket::mem_t[], uint32_t, uint32_t, Curve##_affine::mem_t[], const vec2d_t<uint32_t>, const vec2d_t<uint32_t>, uint32_t); \
    template __global__ void accumulate_large<Curve##_bucket, Curve##_affine::mem_t>(Curve##_bucket::mem_t[], uint32_t, const Curve##_affine::mem_t[], const vec2d_t<uint32_t>, const vec2d_t<uint32_t>); \
    template __global__ void batch_addition<Curve##_bucket>(Curve##_bucket::mem_t[], const Curve##_affine::mem_t[], size_t, const uint32_t[], const uint32_t&); \
    template __global__ void collect_windows<Curve##_bucket>(const Curve##_bucket::mem_t[], Curve##_bucket::mem_t[], uint32_t, uint32_t, uint32_t, uint32_t, bool); \
    template __global__ void collect_final<Curve##_bucket>(Curve##_bucket::mem_t[], uint32_t, uint32_t); \
    template __global__ void integrate<Curve##_bucket>(Curve##_bucket::mem_t[], uint32_t, uint32_t, uint32_t); \
    template __global__ void precompute_shifted_bases<Curve##_bucket, Field>(Curve##_affine*, const Curve##_affine*, size_t);

INSTANTIATE_MSM_KERNELS(tom, p_t, &p_a)
INSTANTIATE_MSM_KERNELS(jerry, q_t, &q_a)
INSTANTIATE_MSM_KERNELS(tom384, tom384_t, &tom384_a)
INSTANTIATE_MSM_KERNELS(jerry384, jerry384_t, &jerry384_a)
INSTANTIATE_MSM_KERNELS(pallas, pasta_fp, nullptr)
INSTANTIATE_MSM_KERNELS(vesta, pasta_fq, nullptr)
#undef INSTANTIATE_MSM_KERNELS

// The launch sites are in the host pass, so instantiate the device kernels here.
template __global__ void ipa_fold::fold_pairs<tom_bucket, p_t>(
    const tom_affine*, uint32_t*, size_t, ipa_fold::Digits<256>);
template __global__ void ipa_fold::fold_pairs<jerry_bucket, q_t>(
    const jerry_affine*, uint32_t*, size_t, ipa_fold::Digits<256>);
template __global__ void ipa_fold::fold_pairs<tom384_bucket, tom384_t>(
    const tom384_affine*, uint32_t*, size_t, ipa_fold::Digits<384>);
template __global__ void ipa_fold::fold_pairs<jerry384_bucket, jerry384_t>(
    const jerry384_affine*, uint32_t*, size_t, ipa_fold::Digits<384>);

#ifndef __CUDA_ARCH__
namespace {
// Sppark shares streams and kernel scheduling state between MSM objects.
std::mutex operation_mutex;
class StreamBorrowGuard {
    const stream_t& stream;
public:
    explicit StreamBorrowGuard(const stream_t& s) : stream(s) {}
    ~StreamBorrowGuard() noexcept { try { stream.sync(); } catch (...) {} }
};

struct DeviceDeleter {
    void operator()(gpu_t* gpu) const noexcept {
        if (gpu) {
            (void)cudaSetDevice(gpu->cid());
            delete gpu;
        }
    }
};

std::vector<std::unique_ptr<gpu_t, DeviceDeleter>>& devices() {
    static std::vector<std::unique_ptr<gpu_t, DeviceDeleter>> registry;
    return registry;
}

void check_device(int device) {
    int count = 0;
    CUDA_OK(cudaGetDeviceCount(&count));
    if (device < 0 || device >= count) throw std::invalid_argument("invalid CUDA device index");
    CUDA_OK(cudaSetDevice(device));
    cudaDeviceProp properties;
    CUDA_OK(cudaGetDeviceProperties(&properties, device));
    if (properties.major < 7 || !properties.cooperativeLaunch)
        throw std::invalid_argument("CUDA device requires Volta or newer and cooperative launch");
}

void error_text(uint8_t* output, size_t capacity, const char* message) noexcept {
    if (capacity == 0) return;
    const size_t count = std::min(capacity - 1, std::strlen(message));
    std::memcpy(output, message, count);
    output[count] = 0;
}

template<class F> int boundary(uint8_t* error, size_t capacity, F operation) noexcept {
    try {
        std::lock_guard<std::mutex> guard(operation_mutex);
        operation();
        return 0;
    } catch (const cuda_error& e) {
        error_text(error, capacity, e.what());
        return e.code() ? e.code() : -1;
    } catch (const std::exception& e) {
        error_text(error, capacity, e.what());
        return -1;
    } catch (...) {
        error_text(error, capacity, "unknown CUDA MSM failure");
        return -1;
    }
}

template<size_t N>
std::array<uint64_t, N> read_le(const uint8_t* bytes) {
    std::array<uint64_t, N> result{};
    static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian host required");
    std::memcpy(result.data(), bytes, sizeof(result));
    return result;
}

template<size_t N>
void write_le(uint8_t* bytes, const std::array<uint64_t, N>& limbs) {
    std::memcpy(bytes, limbs.data(), sizeof(limbs));
}

template<class Field, const Field* A>
typename xyzz_t<Field, Field, A>::affine_t read_base(const uint8_t* bytes, const Field& b) {
    constexpr size_t width = sizeof(Field);
    const auto x = read_le<width/8>(bytes), y = read_le<width/8>(bytes + width);
    if (!Field::canonical_valid(x.data()) || !Field::canonical_valid(y.data()))
        throw std::invalid_argument("noncanonical base coordinate");
    const auto fx = Field::from_canonical(x.data()), fy = Field::from_canonical(y.data());
    if (!(fx.is_zero() && fy.is_zero())) {
        auto x_squared = fx * fx;
        if constexpr (A != nullptr) x_squared += *A;
        if (fy * fy != x_squared * fx + b)
            throw std::invalid_argument("base point is not on the selected curve");
    }
    return {fx, fy};
}

template<class Field, class Scalar, const Field* A, const uint64_t* B>
void fold_key(const gpu_t& gpu, const uint8_t* bases, size_t pairs,
              const uint8_t* weights, uint8_t* output) {
    using Point = xyzz_t<Field, Field, A>;
    using Affine = typename Point::affine_t;
    constexpr size_t width = sizeof(Field);
    static_assert(sizeof(Scalar) == width, "IPA coordinate and scalar widths must match");
    constexpr int bits = 8 * width;
    constexpr unsigned threads = 64;
    if (pairs > INT32_MAX) throw std::invalid_argument("too many key fold pairs");
    ipa_fold::Digits<bits> digits;
    for (size_t i = 0; i < 2; ++i) {
        const auto w = read_le<width/8>(weights + i*width);
        if (!Scalar::canonical_valid(w.data()))
            throw std::invalid_argument("noncanonical key fold scalar");
        ipa_fold::recode<bits>(i == 0 ? digits.left : digits.right, weights + i*width);
    }
    std::vector<Affine> points;
    points.reserve(2*pairs);
    const auto b = Field::from_canonical(B);
    for (size_t i = 0; i < 2*pairs; ++i)
        points.push_back(read_base<Field, A>(bases + 2*width*i, b));
    dev_ptr_t<Affine> input(2*pairs);
    dev_ptr_t<uint32_t> result(2*width/sizeof(uint32_t)*pairs);
    StreamBorrowGuard borrowed(gpu[2]);
    gpu[2].HtoD(input.data(), points.data(), points.size());
    ipa_fold::fold_pairs<Point, Field><<<(pairs+threads-1)/threads, threads, 0, gpu[2]>>>(
        input.data(), result.data(), pairs, digits);
    CUDA_OK(cudaGetLastError());
    gpu[2].DtoH(output, result.data(), 2*width*pairs);
    gpu[2].sync();
}

struct Context {
    const int device;
    const size_t capacity;
    Context(int d, size_t n) : device(d), capacity(n) {}
    virtual ~Context() = default;
    virtual void run(const uint8_t* scalars, size_t count, uint8_t* result) = 0;
};

template<class Field, class Scalar, const Field* A, const uint64_t* B>
class CurveContext final : public Context {
    using Point = jacobian_t<Field, Field, A>;
    using Bucket = xyzz_t<Field, Field, A>;
    using Affine = typename Bucket::affine_t;
    using Msm = msm_t<Bucket, Point, Affine, ChunkScalar>;
    using DeviceAffine = typename Affine::mem_t;
    static constexpr size_t Width = sizeof(Field);
    static constexpr unsigned Chunks = Width / sizeof(uint32_t);
    static size_t expanded_count(size_t count) {
        if (count > INT32_MAX/Chunks) throw std::invalid_argument("too many MSM bases");
        return count * Chunks;
    }

    // Bases and Sppark buckets are owned independently; constructor failures
    // therefore release already allocated resources.
    // Sppark's resident-pointer overload expects the host affine type; its
    // kernel internally reinterprets this same layout as Affine::mem_t.
    const gpu_t& gpu;
    dev_ptr_t<Affine> points;
    dev_ptr_t<uint32_t> input_scalars;
    dev_ptr_t<ChunkScalar> expanded_scalars;
    Msm engine;

public:
    CurveContext(int device, const uint8_t* bases, size_t count)
        : Context(device, count), gpu(select_gpu(device)), points(expanded_count(count)), input_scalars(Chunks*count), expanded_scalars(Chunks*count), engine(nullptr, std::max(size_t(1), Chunks*count), 0, device) {
        static_assert(sizeof(Affine) == 2*Width && sizeof(DeviceAffine) == sizeof(Affine), "point FFI layout");
        static_assert(sizeof(Scalar) == Width, "scalar FFI layout");
        std::vector<Affine> host_points;
        host_points.reserve(count);
        const auto b = Field::from_canonical(B);
        for (size_t i = 0; i < count; ++i) {
            host_points.push_back(read_base<Field, A>(bases + 2*Width*i, b));
        }
        if (count != 0) {
            dev_ptr_t<Affine> original(count);
            StreamBorrowGuard borrowed(gpu[2]);
            gpu[2].HtoD(original.data(), host_points.data(), count);
            precompute_shifted_bases<Bucket, Field><<<(count+255)/256, 256, 0, gpu[2]>>>(points.data(), original.data(), count);
            CUDA_OK(cudaGetLastError());
            gpu[2].sync();
        }
    }

    void run(const uint8_t* inputs, size_t count, uint8_t* output) override {
        if (count > capacity) throw std::invalid_argument("scalar count exceeds loaded bases");
        std::memset(output, 0, 2*Width);
        if (count == 0) return;
        for (size_t i = 0; i < count; ++i) {
            const auto value = read_le<Width/8>(inputs + Width*i);
            if (!Scalar::canonical_valid(value.data()))
                throw std::invalid_argument("noncanonical scalar");
        }
        Point result;
        StreamBorrowGuard borrowed(gpu[2]);
        gpu[2].HtoD(input_scalars.data(), inputs, Chunks*count);
        expand_scalar_chunks<Chunks><<<(count+31)/32, 32, 0, gpu[2]>>>(expanded_scalars.data(), input_scalars.data(), count);
        CUDA_OK(cudaGetLastError());
        const auto status = engine.invoke(result, points, Chunks*count, expanded_scalars, false);
        if (status.code != 0) throw std::runtime_error(cudaGetErrorString(cudaError_t(status.code)));
        if (!result.is_inf()) {
            struct Coordinates {
                Field x, y;
                Coordinates(const Field& x, const Field& y, bool) : x(x), y(y) {}
            };
            const Affine affine = result;
            const Coordinates coordinates = affine;
            write_le(output, coordinates.x.to_canonical());
            write_le(output + Width, coordinates.y.to_canonical());
        }
    }
};
} // namespace

// Implement the small Sppark device interface lazily. Device IDs here are CUDA
// runtime IDs, including CUDA_VISIBLE_DEVICES remapping.
const gpu_t& select_gpu(int device) {
    if (device == -1) CUDA_OK(cudaGetDevice(&device));
    check_device(device);
    auto& registry = devices();
    if (registry.size() <= size_t(device)) registry.resize(size_t(device) + 1);
    if (!registry[device]) {
        cudaDeviceProp properties;
        CUDA_OK(cudaGetDeviceProperties(&properties, device));
        registry[device].reset(new gpu_t(device, device, properties));
    }
    return *registry[device];
}

const cudaDeviceProp& gpu_props(int device) {
    // Kernel launches query this repeatedly; boundaries already select the device.
    const auto& registry = devices();
    if (device < 0 || size_t(device) >= registry.size() || !registry[device])
        throw std::invalid_argument("CUDA device has not been initialized");
    return registry[device]->props();
}

extern "C" int tj_gpu_probe(int device, uint8_t* error, size_t capacity) noexcept {
    return boundary(error, capacity, [&] {
        check_device(device);
        CUDA_OK(cudaFree(nullptr));
        (void)select_gpu(device);
    });
}

extern "C" int tj_gpu_new(uint32_t curve, int device, const uint8_t* bases, size_t count,
                           void** output, uint8_t* error, size_t capacity) noexcept {
    *output = nullptr;
    return boundary(error, capacity, [&] {
        check_device(device);
        if (curve == 0) *output = new CurveContext<p_t, q_t, &p_a, p_b>(device, bases, count);
        else if (curve == 1) *output = new CurveContext<q_t, p_t, &q_a, q_b>(device, bases, count);
        else if (curve == 2) *output = new CurveContext<pasta_fp, pasta_fq, nullptr, pasta_b>(device, bases, count);
        else if (curve == 3) *output = new CurveContext<pasta_fq, pasta_fp, nullptr, pasta_b>(device, bases, count);
        else if (curve == 4) *output = new CurveContext<tom384_t, jerry384_t, &tom384_a, tom384_b>(device, bases, count);
        else if (curve == 5) *output = new CurveContext<jerry384_t, tom384_t, &jerry384_a, jerry384_b>(device, bases, count);
        else throw std::invalid_argument("unknown curve");
    });
}

extern "C" int tj_gpu_msm(void* opaque, const uint8_t* scalars, size_t count,
                           uint8_t* output, uint8_t* error, size_t capacity) noexcept {
    return boundary(error, capacity, [&] {
        auto* context = static_cast<Context*>(opaque);
        CUDA_OK(cudaSetDevice(context->device));
        context->run(scalars, count, output);
    });
}

extern "C" int tj_gpu_fold_key(uint32_t curve, int device, const uint8_t* bases, size_t pairs,
                               const uint8_t* weights, uint8_t* output,
                               uint8_t* error, size_t capacity) noexcept {
    return boundary(error, capacity, [&] {
        if (pairs == 0) return;
        const auto& gpu = select_gpu(device);
        if (curve == 0) fold_key<p_t, q_t, &p_a, p_b>(gpu, bases, pairs, weights, output);
        else if (curve == 1) fold_key<q_t, p_t, &q_a, q_b>(gpu, bases, pairs, weights, output);
        else if (curve == 4) fold_key<tom384_t, jerry384_t, &tom384_a, tom384_b>(gpu, bases, pairs, weights, output);
        else if (curve == 5) fold_key<jerry384_t, tom384_t, &jerry384_a, jerry384_b>(gpu, bases, pairs, weights, output);
        else throw std::invalid_argument("key folding requires a Tom/Jerry curve");
    });
}

extern "C" void tj_gpu_drop(void* opaque) noexcept {
    // Drop cannot report device failures; owned allocations use best-effort cleanup.
    uint8_t ignored[1];
    (void)boundary(ignored, sizeof(ignored), [&] {
        auto* context = static_cast<Context*>(opaque);
        (void)cudaSetDevice(context->device);
        delete context;
    });
}
#endif
