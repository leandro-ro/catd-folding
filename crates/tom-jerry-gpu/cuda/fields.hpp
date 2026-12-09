#pragma once
#include <cstdint>
#ifdef __CUDA_ARCH__
#define FIELD_INLINE __device__ __forceinline__
#else
#define FIELD_INLINE
#endif

// NVCC needs the same field type name on host and device, with different Montgomery backends.
#define DEFINE_MSM_FIELD(Field, Mont) \
    struct Field : public Mont { \
        using mem_t = Field; \
        FIELD_INLINE Field() = default; \
        FIELD_INLINE Field(const Mont& value) : Mont(value) {} \
        template<class... Args> constexpr Field(Args... args) : Mont{args...} {} \
    }

#ifdef __CUDA_ARCH__
#include <ff/mont_t.cuh>
static __device__ __constant__ const uint32_t p_mod[8] = {0xb1c4b117U, 0x93135661U, 0x30e73177U, 0x7e72b42bU, 0x00000001U, 0x00000000U, 0x00000001U, 0xffffffffU};
static __device__ __constant__ const uint32_t p_rr[8] = {0x910d33ecU, 0xbc7ba9fcU, 0x07eae97fU, 0xd8488344U, 0xa0ed6777U, 0x362b66e6U, 0x21d30291U, 0xa057002aU};
static __device__ __constant__ const uint32_t p_one[8] = {0x4e3b4ee9U, 0x6ceca99eU, 0xcf18ce88U, 0x818d4bd4U, 0xfffffffeU, 0xffffffffU, 0xfffffffeU, 0x00000000U};
static __device__ __constant__ uint32_t p_m0 = 0x0f646959U;
using p_mont = mont_t<256, p_mod, p_m0, p_rr, p_one>;
DEFINE_MSM_FIELD(p_t, p_mont);
static __device__ __constant__ const p_t p_a = {0xc712c45cU, 0x4c4d5986U, 0xc39cc5deU, 0xf9cad0acU, 0x00000005U, 0x00000000U, 0x00000004U, 0xfffffffcU};
static __device__ __constant__ const uint32_t q_mod[8] = {0xffffffffU, 0xffffffffU, 0xffffffffU, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU};
static __device__ __constant__ const uint32_t q_rr[8] = {0x00000003U, 0x00000000U, 0xffffffffU, 0xfffffffbU, 0xfffffffeU, 0xffffffffU, 0xfffffffdU, 0x00000004U};
static __device__ __constant__ const uint32_t q_one[8] = {0x00000001U, 0x00000000U, 0x00000000U, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 0x00000000U};
static __device__ __constant__ uint32_t q_m0 = 0x00000001U;
using q_mont = mont_t<256, q_mod, q_m0, q_rr, q_one>;
DEFINE_MSM_FIELD(q_t, q_mont);
static __device__ __constant__ const q_t q_a = {0xfffffffcU, 0xffffffffU, 0xffffffffU, 0x00000003U, 0x00000000U, 0x00000000U, 0x00000004U, 0xfffffffcU};

// Sppark's inverse needs a full-width multiple of each 255-bit modulus.
static __device__ __constant__ const uint32_t pasta_fp_mod[8] = {0x00000001U, 0x992d30edU, 0x094cf91bU, 0x224698fcU, 0, 0, 0, 0x40000000U};
static __device__ __constant__ const uint32_t pasta_fp_modx[8] = {0x00000002U, 0x325a61daU, 0x1299f237U, 0x448d31f8U, 0, 0, 0, 0x80000000U};
static __device__ __constant__ const uint32_t pasta_fp_rr[8] = {0x0000000fU, 0x8c78ecb3U, 0x8b0de0e7U, 0xd7d30dbdU, 0xc3c95d18U, 0x7797a99bU, 0x7b9cb714U, 0x096d41afU};
static __device__ __constant__ const uint32_t pasta_fp_one[8] = {0xfffffffdU, 0x34786d38U, 0xe41914adU, 0x992c350bU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0x3fffffffU};
static __device__ __constant__ const uint32_t pasta_fq_mod[8] = {0x00000001U, 0x8c46eb21U, 0x0994a8ddU, 0x224698fcU, 0, 0, 0, 0x40000000U};
static __device__ __constant__ const uint32_t pasta_fq_modx[8] = {0x00000002U, 0x188dd642U, 0x132951bbU, 0x448d31f8U, 0, 0, 0, 0x80000000U};
static __device__ __constant__ const uint32_t pasta_fq_rr[8] = {0x0000000fU, 0xfc9678ffU, 0x891a16e3U, 0x67bb433dU, 0x04ccf590U, 0x7fae2310U, 0x7ccfdaa9U, 0x096d41afU};
static __device__ __constant__ const uint32_t pasta_fq_one[8] = {0xfffffffdU, 0x5b2b3e9cU, 0xe3420567U, 0x992c350bU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0x3fffffffU};
static __device__ __constant__ uint32_t pasta_m0 = 0xffffffffU;
using pasta_fp_mont = mont_t<255, pasta_fp_mod, pasta_m0, pasta_fp_rr, pasta_fp_one, pasta_fp_modx>;
using pasta_fq_mont = mont_t<255, pasta_fq_mod, pasta_m0, pasta_fq_rr, pasta_fq_one, pasta_fq_modx>;
static __device__ __constant__ const uint32_t tom384_mod[12] = {0x978917c5U, 0x9c434bbdU, 0xdffd2659U, 0xb08d5f5eU, 0x8669fb41U, 0xaf5f689fU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
static __device__ __constant__ const uint32_t tom384_rr[12] = {0x4185e5d4U, 0x5ae83e99U, 0x2e1ae68eU, 0x6a2db07fU, 0xc15cfce8U, 0x713a980fU, 0xe9c1db38U, 0x5d992b3bU, 0x031c01a2U, 0xe24b6dcaU, 0xd144bbc3U, 0xbaa5f21aU};
static __device__ __constant__ const uint32_t tom384_one[12] = {0x6876e83bU, 0x63bcb442U, 0x2002d9a6U, 0x4f72a0a1U, 0x799604beU, 0x50a09760U, 0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U};
static __device__ __constant__ uint32_t tom384_m0 = 0x77dbb0f3U;
using tom384_mont = mont_t<384, tom384_mod, tom384_m0, tom384_rr, tom384_one>;
static __device__ __constant__ const uint32_t jerry384_mod[12] = {0xffffffffU, 0x00000000U, 0x00000000U, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
static __device__ __constant__ const uint32_t jerry384_rr[12] = {0x00000001U, 0xfffffffeU, 0x00000000U, 0x00000002U, 0x00000000U, 0xfffffffeU, 0x00000000U, 0x00000002U, 0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U};
static __device__ __constant__ const uint32_t jerry384_one[12] = {0x00000001U, 0xffffffffU, 0xffffffffU, 0x00000000U, 0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U};
static __device__ __constant__ uint32_t jerry384_m0 = 0x00000001U;
using jerry384_mont = mont_t<384, jerry384_mod, jerry384_m0, jerry384_rr, jerry384_one>;
#else
#include "host_field.hpp"
// NVCC's host registration stubs also reference the device constants by name.
static constexpr uint32_t p_m0 = 0x0f646959U;
static constexpr uint32_t q_m0 = 0x00000001U;
inline constexpr uint64_t p_mod[4] = {0x93135661b1c4b117ULL, 0x7e72b42b30e73177ULL, 0x0000000000000001ULL, 0xffffffff00000001ULL};
inline constexpr uint64_t p_rr[4] = {0xbc7ba9fc910d33ecULL, 0xd848834407eae97fULL, 0x362b66e6a0ed6777ULL, 0xa057002a21d30291ULL};
inline constexpr uint64_t p_one[4] = {0x6ceca99e4e3b4ee9ULL, 0x818d4bd4cf18ce88ULL, 0xfffffffffffffffeULL, 0x00000000fffffffeULL};
using p_mont = host_mont_t<p_mod, p_rr, p_one, 0xe0a2f6a60f646959ULL>;
DEFINE_MSM_FIELD(p_t, p_mont);
static constexpr p_t p_a = {0x4c4d5986c712c45cULL, 0xf9cad0acc39cc5deULL, 0x0000000000000005ULL, 0xfffffffc00000004ULL};
static constexpr uint64_t p_b[4] = {0x863e60f20219fc56ULL, 0x36b06aceeb354224ULL, 0x6fb552f8e21ed4acULL, 0xb441071b12f4a036ULL};
inline constexpr uint64_t q_mod[4] = {0xffffffffffffffffULL, 0x00000000ffffffffULL, 0x0000000000000000ULL, 0xffffffff00000001ULL};
inline constexpr uint64_t q_rr[4] = {0x0000000000000003ULL, 0xfffffffbffffffffULL, 0xfffffffffffffffeULL, 0x00000004fffffffdULL};
inline constexpr uint64_t q_one[4] = {0x0000000000000001ULL, 0xffffffff00000000ULL, 0xffffffffffffffffULL, 0x00000000fffffffeULL};
using q_mont = host_mont_t<q_mod, q_rr, q_one, 0x0000000000000001ULL>;
DEFINE_MSM_FIELD(q_t, q_mont);
static constexpr q_t q_a = {0xfffffffffffffffcULL, 0x00000003ffffffffULL, 0x0000000000000000ULL, 0xfffffffc00000004ULL};
static constexpr uint64_t q_b[4] = {0x2d14768f57a8e397ULL, 0x9ec56761e2e3edd1ULL, 0x7749f36302fe09a7ULL, 0x2cdd09a8723361a7ULL};
static constexpr uint32_t pasta_m0 = 0xffffffffU;
inline constexpr uint64_t pasta_fp_mod[4] = {0x992d30ed00000001ULL, 0x224698fc094cf91bULL, 0, 0x4000000000000000ULL};
inline constexpr uint64_t pasta_fp_modx[4] = {0x325a61da00000002ULL, 0x448d31f81299f237ULL, 0, 0x8000000000000000ULL};
inline constexpr uint64_t pasta_fp_rr[4] = {0x8c78ecb30000000fULL, 0xd7d30dbd8b0de0e7ULL, 0x7797a99bc3c95d18ULL, 0x096d41af7b9cb714ULL};
inline constexpr uint64_t pasta_fp_one[4] = {0x34786d38fffffffdULL, 0x992c350be41914adULL, 0xffffffffffffffffULL, 0x3fffffffffffffffULL};
inline constexpr uint64_t pasta_fq_mod[4] = {0x8c46eb2100000001ULL, 0x224698fc0994a8ddULL, 0, 0x4000000000000000ULL};
inline constexpr uint64_t pasta_fq_modx[4] = {0x188dd64200000002ULL, 0x448d31f8132951bbULL, 0, 0x8000000000000000ULL};
inline constexpr uint64_t pasta_fq_rr[4] = {0xfc9678ff0000000fULL, 0x67bb433d891a16e3ULL, 0x7fae231004ccf590ULL, 0x096d41af7ccfdaa9ULL};
inline constexpr uint64_t pasta_fq_one[4] = {0x5b2b3e9cfffffffdULL, 0x992c350be3420567ULL, 0xffffffffffffffffULL, 0x3fffffffffffffffULL};
using pasta_fp_mont = host_mont_t<pasta_fp_mod, pasta_fp_rr, pasta_fp_one, 0x992d30ecffffffffULL>;
using pasta_fq_mont = host_mont_t<pasta_fq_mod, pasta_fq_rr, pasta_fq_one, 0x8c46eb20ffffffffULL>;
inline constexpr uint64_t pasta_b[4] = {5, 0, 0, 0};
inline constexpr uint64_t tom384_mod[6] = {0x9c434bbd978917c5ULL, 0xb08d5f5edffd2659ULL, 0xaf5f689f8669fb41ULL, 0xfffffffffffffffeULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL};
inline constexpr uint64_t tom384_rr[6] = {0x5ae83e994185e5d4ULL, 0x6a2db07f2e1ae68eULL, 0x713a980fc15cfce8ULL, 0x5d992b3be9c1db38ULL, 0xe24b6dca031c01a2ULL, 0xbaa5f21ad144bbc3ULL};
inline constexpr uint64_t tom384_one[6] = {0x63bcb4426876e83bULL, 0x4f72a0a12002d9a6ULL, 0x50a09760799604beULL, 0x0000000000000001ULL, 0x0000000000000000ULL, 0x0000000000000000ULL};
static constexpr uint32_t tom384_m0 = 0x77dbb0f3U;
using tom384_mont = host_mont_t<tom384_mod, tom384_rr, tom384_one, 0x8c13dddb77dbb0f3ULL, 6>;
inline constexpr uint64_t tom384_b[6] = {0x62a2cce400cb1e4bULL, 0x9e9f684099f2a51cULL, 0x74ea0dee48a4ec0cULL, 0x0499223db5e004c6ULL, 0x87d37f8c4fee893cULL, 0x9b5b584b655fdcb0ULL};
inline constexpr uint64_t jerry384_mod[6] = {0x00000000ffffffffULL, 0xffffffff00000000ULL, 0xfffffffffffffffeULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL};
inline constexpr uint64_t jerry384_rr[6] = {0xfffffffe00000001ULL, 0x0000000200000000ULL, 0xfffffffe00000000ULL, 0x0000000200000000ULL, 0x0000000000000001ULL, 0x0000000000000000ULL};
inline constexpr uint64_t jerry384_one[6] = {0xffffffff00000001ULL, 0x00000000ffffffffULL, 0x0000000000000001ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL};
static constexpr uint32_t jerry384_m0 = 0x00000001U;
using jerry384_mont = host_mont_t<jerry384_mod, jerry384_rr, jerry384_one, 0x0000000100000001ULL, 6>;
inline constexpr uint64_t jerry384_b[6] = {0xdf04ec985cfff506ULL, 0x9ea41f7d64948fe9ULL, 0x990a13beb4089255ULL, 0xf422e5d3a567b233ULL, 0xe9e75eda4af7a13dULL, 0x209983aa08af2dc3ULL};
#endif

DEFINE_MSM_FIELD(pasta_fp, pasta_fp_mont);
DEFINE_MSM_FIELD(pasta_fq, pasta_fq_mont);
DEFINE_MSM_FIELD(tom384_t, tom384_mont);
#ifdef __CUDA_ARCH__
static __device__ __constant__ const tom384_t tom384_a = {0x3a3dcf7dU, 0xf335d6a0U, 0xe6c089c7U, 0x66585e3fU, 0xa9924d7eU, 0xf85c3c0aU, 0x5ed37f09U, 0x112a8696U, 0x82fc3728U, 0xd7f1f775U, 0x4d46e3b6U, 0x2446cfcdU};
#else
static constexpr tom384_t tom384_a = {0xf335d6a03a3dcf7dULL, 0x66585e3fe6c089c7ULL, 0xf85c3c0aa9924d7eULL, 0x112a86965ed37f09ULL, 0xd7f1f77582fc3728ULL, 0x2446cfcd4d46e3b6ULL};
#endif
static_assert(sizeof(tom384_t) == 48 && alignof(tom384_t) == 16, "384-bit field layout");
DEFINE_MSM_FIELD(jerry384_t, jerry384_mont);
#ifdef __CUDA_ARCH__
static __device__ __constant__ const jerry384_t jerry384_a = {0xfffffffcU, 0x00000003U, 0x00000000U, 0xfffffffcU, 0xfffffffbU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
#else
static constexpr jerry384_t jerry384_a = {0x00000003fffffffcULL, 0xfffffffc00000000ULL, 0xfffffffffffffffbULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL};
#endif
static_assert(sizeof(jerry384_t) == 48 && alignof(jerry384_t) == 16, "384-bit field layout");
#undef DEFINE_MSM_FIELD
#undef FIELD_INLINE
static_assert(sizeof(p_t) == 32 && sizeof(q_t) == 32 && sizeof(pasta_fp) == 32 && sizeof(pasta_fq) == 32, "field FFI layout");
