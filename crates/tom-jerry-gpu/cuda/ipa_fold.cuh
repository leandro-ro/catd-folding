#pragma once

namespace ipa_fold {
template<int bits>
struct Digits {
    int8_t left[bits + 1]{}, right[bits + 1]{};
};

template<int bits>
inline int bit_at(const uint8_t* scalar, int bit) {
    return bit < bits ? (scalar[bit / 8] >> (bit % 8)) & 1 : 0;
}

// Signed non-adjacent digits reduce additions. Each scalar is shared by the batch.
template<int bits>
inline void recode(int8_t* digits, const uint8_t* scalar) {
    int carry = 0;
    for (int bit = 0; bit <= bits; ++bit) {
        const int value = bit_at<bits>(scalar, bit) + carry;
        digits[bit] = value & 1;
        if (digits[bit] != 0 && bit_at<bits>(scalar, bit + 1))
            digits[bit] = -1;
        carry = (value - digits[bit]) / 2;
    }
}

template<class Point, class Field, int bits>
__global__ void fold_pairs(const typename Point::affine_t* input, uint32_t* output,
                           size_t pairs, Digits<bits> digits) {
#ifdef __CUDA_ARCH__
    using Affine = typename Point::affine_t;
    constexpr int limbs = sizeof(Field) / sizeof(uint32_t);
    const size_t i = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    Field zero;
    zero.zero();
    const Affine left = i < pairs ? input[i] : Affine(zero, zero);
    const Affine right = i < pairs ? input[pairs + i] : Affine(zero, zero);
    Point sum;
    sum = left;
    sum.add(right);
    auto negated = right;
    negated.cneg(true);
    Point difference;
    difference = left;
    difference.add(negated);

    Point folded(zero, zero, true);
    for (int bit = bits; bit >= 0; --bit) {
        const Point doubled = folded;
        folded.add(doubled);
        const int l = digits.left[bit], r = digits.right[bit];
        if (l && r) {
            Point term = l == r ? sum : difference;
            term.cneg(l < 0);
            folded.add(term);
        } else if (l) {
            auto term = left;
            term.cneg(l < 0);
            folded.add(term);
        } else if (r) {
            auto term = right;
            term.cneg(r < 0);
            folded.add(term);
        }
    }
    // Montgomery inversion uses paired lanes, including the padded lanes.
    __syncwarp();
    struct Coordinates {
        Field x, y;
        __device__ Coordinates(const Field& x, const Field& y, bool) : x(x), y(y) {}
    };
    const Affine affine = folded;
    Coordinates coords = affine;
    coords.x.from();
    coords.y.from();
    if (i < pairs) {
        #pragma unroll
        for (int j = 0; j < limbs; ++j) {
            output[2 * limbs * i + j] = coords.x[j];
            output[2 * limbs * i + limbs + j] = coords.y[j];
        }
    }
#endif
}
} // namespace ipa_fold
