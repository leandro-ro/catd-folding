#ifndef CATD_GPU_HOST_FIELD_HPP
#define CATD_GPU_HOST_FIELD_HPP
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <algorithm>

// Host counterpart of Sppark's mont_t; limbs store x * 2^(64*N) mod MOD.
template<const uint64_t* MOD, const uint64_t* RR, const uint64_t* ONE, uint64_t M0, size_t N = 4>
struct alignas(N == 6 ? 16 : 32) host_mont_t {
    using mem_t = host_mont_t;
    static constexpr unsigned nbits = 64*N;
    static constexpr unsigned degree = 1;
    static constexpr unsigned bit_length() { return nbits; }
    uint64_t limbs[N]{};

    constexpr host_mont_t() = default;
    explicit host_mont_t(uint64_t x) : limbs{x} { to(); }
    // Multi-limb constants are already in Montgomery form.
    template<class... Words, std::enable_if_t<sizeof...(Words) == N, int> = 0>
    constexpr host_mont_t(Words... words) : limbs{static_cast<uint64_t>(words)...} {}
    explicit host_mont_t(const uint64_t* raw) { std::memcpy(limbs,raw,sizeof(limbs)); }

    operator void*() { return limbs; }
    operator const void*() const { return limbs; }
    uint64_t& operator[](size_t i) { return limbs[i]; }
    const uint64_t& operator[](size_t i) const { return limbs[i]; }
    static bool canonical_valid(const uint64_t x[N]) { return less(x,MOD); }
    static host_mont_t from_canonical(const uint64_t x[N]) {
        assert(canonical_valid(x));
        host_mont_t out(x); out.to(); return out;
    }
    std::array<uint64_t,N> to_canonical() const {
        host_mont_t out=*this; out.from();
        std::array<uint64_t,N> result;
        std::copy_n(out.limbs, N, result.begin());
        return result;
    }
    void to() { *this = multiply(*this,host_mont_t(RR)); }
    void from() { host_mont_t raw_one; raw_one[0] = 1; *this = multiply(*this,raw_one); }
    void zero() { std::memset(limbs,0,sizeof(limbs)); }
    bool is_zero() const { for (auto limb : limbs) if (limb) return false; return true; }
    bool is_zero(const host_mont_t& b) const { return is_zero() && b.is_zero(); }
    static host_mont_t one(bool or_zero=false) { return or_zero ? host_mont_t() : host_mont_t(ONE); }
    static host_mont_t csel(const host_mont_t& a,const host_mont_t& b,bool sel_a) { return sel_a?a:b; }
    friend host_mont_t czero(const host_mont_t& a,bool set_zero) { return set_zero?host_mont_t():a; }

    host_mont_t& operator+=(const host_mont_t& b) {
        uint64_t carry=0;
        for(size_t i=0;i<N;++i) {
            __uint128_t s=(__uint128_t)limbs[i]+b[i]+carry;
            limbs[i]=(uint64_t)s; carry=(uint64_t)(s>>64);
        }
        if(carry || !less(limbs,MOD)) subtract(limbs,MOD);
        return *this;
    }
    host_mont_t& operator-=(const host_mont_t& b) {
        if(subtract(limbs,b.limbs)) {
            uint64_t carry=0;
            for(size_t i=0;i<N;++i) {
                __uint128_t s=(__uint128_t)limbs[i]+MOD[i]+carry;
                limbs[i]=(uint64_t)s; carry=(uint64_t)(s>>64);
            }
        }
        return *this;
    }
    host_mont_t& operator*=(const host_mont_t& b) { return *this=multiply(*this,b); }
    host_mont_t& operator<<=(unsigned shift) { while(shift--) *this+=*this; return *this; }
    host_mont_t& operator>>=(unsigned shift) {
        while(shift--) {
            uint64_t carry=0;
            if(limbs[0]&1) {
                for(size_t i=0;i<N;++i) {
                    __uint128_t s=(__uint128_t)limbs[i]+MOD[i]+carry;
                    limbs[i]=(uint64_t)s; carry=(uint64_t)(s>>64);
                }
            }
            for(size_t i=N;i--;) { uint64_t low=limbs[i]&1; limbs[i]=(limbs[i]>>1)|(carry<<63); carry=low; }
        }
        return *this;
    }
    host_mont_t& sqr() { return *this*=*this; }
    host_mont_t pow(unsigned exponent) const {
        host_mont_t out=one(), base=*this;
        while(exponent) { if(exponent&1) out*=base; exponent>>=1; if(exponent) base.sqr(); }
        return out;
    }
    host_mont_t& operator^=(unsigned exponent) { return *this=pow(exponent); }
    host_mont_t inverse() const {
        // Zero maps to zero, matching Sppark's affine infinity conversion.
        if(is_zero()) return {};
        uint64_t exponent[N]; std::memcpy(exponent,MOD,sizeof(exponent));
        const uint64_t two[N]={2}; subtract(exponent,two);
        host_mont_t out=one();
        for(size_t i=nbits;i--;) { out.sqr(); if((exponent[i/64]>>(i%64))&1) out*=*this; }
        return out;
    }
    host_mont_t& operator/=(const host_mont_t& b) { return *this*=b.inverse(); }
    host_mont_t& cneg(bool flag) {
        if(flag && !is_zero()) { uint64_t tmp[N]; std::memcpy(tmp,MOD,sizeof(tmp)); subtract(tmp,limbs); std::memcpy(limbs,tmp,sizeof(tmp)); }
        return *this;
    }
    static host_mont_t cneg(const host_mont_t& a,bool flag) {
        host_mont_t out = a;
        return out.cneg(flag);
    }
    host_mont_t operator-() const { return cneg(*this,true); }
    friend bool operator==(const host_mont_t& a,const host_mont_t& b) {
        return std::equal(a.limbs, a.limbs + N, b.limbs);
    }
    friend bool operator!=(const host_mont_t& a,const host_mont_t& b) { return !(a==b); }
    friend host_mont_t operator+(const host_mont_t& a,const host_mont_t& b) {
        host_mont_t out = a;
        return out += b;
    }
    friend host_mont_t operator-(const host_mont_t& a,const host_mont_t& b) {
        host_mont_t out = a;
        return out -= b;
    }
    friend host_mont_t operator*(const host_mont_t& a,const host_mont_t& b) { return multiply(a,b); }
    friend host_mont_t operator<<(const host_mont_t& a,unsigned n) {
        host_mont_t out = a;
        return out <<= n;
    }
    friend host_mont_t operator>>(const host_mont_t& a,unsigned n) {
        host_mont_t out = a;
        return out >>= n;
    }
    friend host_mont_t operator^(const host_mont_t& a,unsigned n) { return a.pow(n); }
    friend host_mont_t sqr(const host_mont_t& a) { return multiply(a,a); }
    friend host_mont_t operator/(const host_mont_t& a,const host_mont_t& b) { return multiply(a,b.inverse()); }
    friend host_mont_t operator/(int numerator,const host_mont_t& b) { assert(numerator==1); return b.inverse(); }

private:
    static bool less(const uint64_t* a,const uint64_t* b) {
        for(size_t i=N;i--;) { if(a[i]!=b[i]) return a[i]<b[i]; }
        return false;
    }
    static uint64_t subtract(uint64_t* a,const uint64_t* b) {
        uint64_t borrow=0;
        for(size_t i=0;i<N;++i) { __uint128_t rhs=(__uint128_t)b[i]+borrow; uint64_t old=a[i]; a[i]=(uint64_t)((__uint128_t)old-rhs); borrow=(__uint128_t)old<rhs; }
        return borrow;
    }
    static host_mont_t multiply(const host_mont_t& a,const host_mont_t& b) {
        uint64_t t[2*N+1]{};
        for(size_t i=0;i<N;++i) {
            uint64_t carry=0;
            for(size_t j=0;j<N;++j) {
                __uint128_t x=(__uint128_t)a[i]*b[j]+t[i+j]+carry;
                t[i+j]=(uint64_t)x; carry=(uint64_t)(x>>64);
            }
            t[i+N]=carry;
        }
        for(size_t i=0;i<N;++i) {
            uint64_t m=t[i]*M0, carry=0;
            for(size_t j=0;j<N;++j) {
                __uint128_t x=(__uint128_t)m*MOD[j]+t[i+j]+carry;
                t[i+j]=(uint64_t)x; carry=(uint64_t)(x>>64);
            }
            for(size_t k=i+N;carry;++k) {
                assert(k<2*N+1);
                __uint128_t x=(__uint128_t)t[k]+carry;
                t[k]=(uint64_t)x; carry=(uint64_t)(x>>64);
            }
        }
        host_mont_t out(t+N);
        if(t[2*N] || !less(out.limbs,MOD)) {
            uint64_t borrow=subtract(out.limbs,MOD);
            assert(t[2*N]==borrow);
        }
        assert(less(out.limbs,MOD));
        return out;
    }
};

inline void vec_select(void* out,const void* a,const void* b,size_t bytes,bool select_a) {
    std::memmove(out,select_a?a:b,bytes);
}
#endif
