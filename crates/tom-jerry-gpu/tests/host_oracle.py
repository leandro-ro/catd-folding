#!/usr/bin/env python3
"""Check production host arithmetic/constants with independent Python integers.

Run: python3 crates/tom-jerry-gpu/tests/host_oracle.py
Requires Python 3.8+ and a C++17 compiler with ASan/UBSan (CXX overrides c++).
No CUDA device or third-party Python packages are needed. Expected group values
come from affine arithmetic below, independently of the production/Sppark code.
This does not test CUDA device execution; run the Rust GPU oracle tests as well.
"""
import json
import os
from pathlib import Path
import random
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
P = int('ffffffff0000000100000000000000017e72b42b30e7317793135661b1c4b117', 16)
Q = int('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16)
PASTA_FP = int('40000000000000000000000000000000224698fc094cf91b992d30ed00000001', 16)
PASTA_FQ = int('40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001', 16)
T384 = int('fffffffffffffffffffffffffffffffffffffffffffffffeaf5f689f8669fb41b08d5f5edffd26599c434bbd978917c5', 16)
J384 = (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1
T384_A = int('821dfdc940e7f074ac481f8b2870c48962cce56abd72dfc42813a944cea15df78dc0a2d97fbf031ed26c9076826940ba', 16)
CURVES = [
    (P, Q, int('b441071b12f4a0366fb552f8e21ed4ac36b06aceeb354224863e60f20219fc56', 16),
     (5, int('3e86c0cfebf2c7165efc7b55f6b24fbe0ed60b9e33ce397c5826108a653de28d', 16))),
    (Q, P, int('2cdd09a8723361a77749f36302fe09a79ec56761e2e3edd12d14768f57a8e397', 16),
     (3, int('698e3fd821a7c568cacca91a44e6496f5c94348cca22df1cc838c72ee0bbc78a', 16))),
]


def add(a, b, p, curve_a=-3):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u and (y + v) % p == 0:
        return None
    slope = ((3*x*x+curve_a)*pow(2*y, -1, p) if a == b else (v-y)*pow(u-x, -1, p)) % p
    nx = (slope*slope-x-u) % p
    return nx, (slope*(x-nx)-y) % p


def mul(scalar, point, p, curve_a=-3):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point, p, curve_a)
        point = add(point, point, p, curve_a)
        scalar >>= 1
    return result


def decode_point(value):
    if value == '00'*64:
        return None
    return tuple(int.from_bytes(bytes.fromhex(value[i:i+64]), 'little') for i in (0, 64))


def check_constants():
    # Check device literals too: these constants are not executed by this host test.
    device = (ROOT/'cuda/fields.hpp').read_text()
    for prefix, p in [('p', P), ('q', Q), ('pasta_fp', PASTA_FP), ('pasta_fq', PASTA_FQ), ('tom384', T384), ('jerry384', J384)]:
        width = 384 if p.bit_length() == 384 else 256
        expected = {'mod': p, 'rr': pow(2, 2*width, p), 'one': pow(2, width, p)}
        if p.bit_length() == 255:
            expected['modx'] = 2*p
        else:
            expected['a'] = ((T384_A if p == T384 else -3)*pow(2, width, p)) % p
        for suffix, value in expected.items():
            match = re.search(r'\b'+prefix+'_'+suffix+r'\b[^=]*=\s*\{([^}]+)\}', device)
            assert match, (prefix, suffix)
            words = [int(x.strip().rstrip('U'), 0) for x in match[1].split(',')]
            assert len(words) == width // 32
            assert sum(x << (32*i) for i, x in enumerate(words)) == value, (prefix, suffix)
        m0_prefix = 'pasta' if p.bit_length() == 255 else prefix
        match = re.search(r'\b'+m0_prefix+r'_m0\s*=\s*(0x[0-9a-fA-F]+)', device)
        assert match and int(match[1], 16) == -pow(p, -1, 1 << 32) % (1 << 32)


CPP = r'''
#include "fields.hpp"
#include <ec/jacobian_t.hpp>
#include <ec/xyzz_t.hpp>
#include <iostream>
#include <iomanip>
#include <string>
#include <cstring>
#include <cassert>
template<size_t N> std::array<uint64_t,N> parse(const std::string& s) {
    std::array<uint64_t,N> a{};
    for(unsigned i=0;i<N;++i) a[i]=std::stoull(s.substr(16*(N-1-i),16),nullptr,16);
    return a;
}
template<class F> void emit(const F& x) {
    auto v=x.to_canonical();
    for(size_t i=v.size();i--;) std::cout<<std::hex<<std::setw(16)<<std::setfill('0')<<v[i];
    std::cout<<" ";
}
template<class F> void field(const std::string& as,const std::string& bs,bool inv) {
    auto av=parse<sizeof(F)/8>(as),bv=parse<sizeof(F)/8>(bs);
    if(!F::canonical_valid(av.data())||!F::canonical_valid(bv.data())) {
        std::cout<<"INVALID\n";return;
    }
    F a=F::from_canonical(av.data()),b=F::from_canonical(bv.data());
    emit(a);emit(a+b);emit(a-b);emit(a*b);emit(a^2u);
    emit(a<<1);emit(a>>1);emit(-a);if(inv)emit(a.inverse());std::cout<<"\n";
}
template<class F,const F* A> void curve(const std::string& ss,const std::string& xs,
        const std::string& ys,const std::string& ex,const std::string& ey) {
    using J=jacobian_t<F,F,A>;using B=xyzz_t<F,F,A>;using AF=Affine_t<F,F,A>;
    constexpr size_t N = sizeof(F)/8;
    auto s=parse<N>(ss),x=parse<N>(xs),y=parse<N>(ys),wantx=parse<N>(ex),wanty=parse<N>(ey);
    AF g{F::from_canonical(x.data()),F::from_canonical(y.data())};
    AF expected{F::from_canonical(wantx.data()),F::from_canonical(wanty.data())};
    J acc;acc.inf();B accb;accb.inf();
    for(size_t i=64*N;i--;) {
        acc.dbl();B tmp=accb;accb.add(tmp);
        if((s[i/64]>>(i%64))&1) {acc.add(g);accb.add(g);}
    }
    auto a=static_cast<AF>(acc);auto b=static_cast<AF>(accb);
    J bj=static_cast<J>(accb);
    J neg=acc;neg.cneg(true);acc.add(neg);
    bool cancel=acc.is_inf();acc.add(g);
    B negb=accb;negb.cneg(true);accb.add(negb);
    bool cancelb=accb.is_inf();accb.add(g);
    std::cout<<(a==expected)<<" "<<(b==expected)<<" "
             <<(static_cast<AF>(bj)==expected)<<" "
             <<(cancel && static_cast<AF>(acc)==g)<<" "
             <<(cancelb && static_cast<AF>(accb)==g)<<"\n";
}
int main() {
    int mode,f,inv;std::string a,b,s,x,y,ex,ey;
    while(std::cin>>mode>>f) {
        if(mode==0) {
            std::cin>>inv>>a>>b;
            if(f==0)field<p_t>(a,b,inv);
            else if(f==1)field<q_t>(a,b,inv);
            else if(f==2)field<pasta_fp>(a,b,inv);
            else if(f==3)field<pasta_fq>(a,b,inv);
            else if(f==4)field<tom384_t>(a,b,inv);
            else field<jerry384_t>(a,b,inv);
        } else {
            std::cin>>s>>x>>y>>ex>>ey;
            if(f==0)curve<p_t,&p_a>(s,x,y,ex,ey);
            else if(f==1)curve<q_t,&q_a>(s,x,y,ex,ey);
            else if(f==4)curve<tom384_t,&tom384_a>(s,x,y,ex,ey);
            else curve<jerry384_t,&jerry384_a>(s,x,y,ex,ey);
        }
    }
}
'''


def main():
    check_constants()
    rng = random.Random(0xc47d256)
    rows, expected = [], []
    for i, p in enumerate([P, Q, PASTA_FP, PASTA_FQ, T384, J384]):
        bits = 384 if p.bit_length() == 384 else 256
        digits = bits//4
        edges = [0, 1, 2, 3, p-1, p-2, p-3, p//2, p//2+1, 1 << (bits-1),
                 (1 << (bits-1))-1, (1 << bits)-p]
        edges += [(1 << k)+d for k in range(1, bits) if k % 32 in (0, 31)
                  for d in [-1, 0, 1] if 0 <= (1 << k)+d < p]
        edges = [value for value in edges if value < p]
        pairs = [(a, b) for a in edges for b in edges]
        pairs += [(rng.randrange(p), rng.randrange(p)) for _ in range(25000)]
        for idx, (a, b) in enumerate(pairs):
            inv = idx < len(edges) or idx % 1000 == 0
            rows.append(f'0 {i} {int(inv)} {a:0{digits}x} {b:0{digits}x}\n')
            result = [a, (a+b) % p, (a-b) % p, a*b % p, a*a % p,
                      2*a % p, a*pow(2, -1, p) % p, (-a) % p]
            if inv:
                result.append(pow(a, -1, p) if a else 0)
            expected.append(' '.join(f'{v:0{digits}x}' for v in result))
        for invalid in [p, (1 << bits)-1]:
            rows.append(f'0 {i} 0 {invalid:0{digits}x} {0:0{digits}x}\n')
            expected.append('INVALID')
    field_count = len(rows)
    fixtures = json.loads((ROOT/'tests/curve_vectors.json').read_text())['curves']
    for i, (name, (p, q, b, g)) in enumerate(zip(['tom', 'jerry'], CURVES)):
        assert (g[1]*g[1]-g[0]**3+3*g[0]-b) % p == 0
        assert mul(q, g, p) is None
        vectors = fixtures[name]
        assert decode_point(vectors['generator_affine_le']) == g
        assert int(vectors['base_modulus_hex'], 16) == p
        assert int(vectors['scalar_modulus_hex'], 16) == q
        for vector in vectors['multiples']:
            s = int(vector['scalar_hex'], 16)
            assert s == int.from_bytes(bytes.fromhex(vector['scalar_le']), 'little')
            assert 0 <= s < q
            want = mul(s, g, p)
            assert want == decode_point(vector['result_affine_le'])
            ex, ey = want or (0, 0)
            rows.append(f'1 {i} {s:064x} {g[0]:064x} {g[1]:064x} {ex:064x} {ey:064x}\n')
            expected.append('1 1 1 1 1')
        for vector in vectors['msm']:
            point = None
            for base, scalar in zip(vector['bases'], vector['scalars']):
                s = int.from_bytes(bytes.fromhex(scalar), 'little')
                point = add(point, mul(s, decode_point(base), p), p)
            assert point == decode_point(vector['result_affine_le'])
    for i, p, order, a, g in [
        (4, T384, J384, T384_A, (2, int('06877d000515d0d307a0934e1d383fef5e38f5e0ca1c44b6bd00aa758298f5cd0e2b41028046866ee020bc04d2e59e8b', 16))),
        (5, J384, T384, -3, (1, int('5362d9d3d174eb4535abcbf8fb6be65713d681322656c1c24b8c310b0215e24d6fa85c664035e8b7dbd4743ab49f9eea', 16))),
    ]:
        for scalar in [0, 1, 2, order-1, order, 1 << 383, (1 << 384)-1, rng.randrange(order)]:
            x, y = mul(scalar, g, p, a) or (0, 0)
            rows.append(f'1 {i} {scalar:096x} {g[0]:096x} {g[1]:096x} {x:096x} {y:096x}\n')
            expected.append('1 1 1 1 1')
    with tempfile.TemporaryDirectory(prefix='catd-host-oracle-') as work:
        source, binary = Path(work)/'oracle.cpp', Path(work)/'oracle'
        cuda_source = (ROOT/'cuda/msm.cu').read_text()
        decoder_start = cuda_source.index('template<size_t N>\nstd::array<uint64_t, N> read_le')
        decoder_end = cuda_source.index('template<size_t N>\nvoid write_le', decoder_start)
        decoder = cuda_source[decoder_start:decoder_end]
        wire_check = r"""
    for (unsigned seed = 0; seed < 256; ++seed) {
        std::array<uint8_t, 55> bytes;
        for (unsigned i = 0; i < bytes.size(); ++i) bytes[i] = uint8_t(seed + 17*i);
        for (unsigned offset = 0; offset < 8; ++offset) {
            auto narrow = read_le<4>(bytes.data() + offset);
            auto wide = read_le<6>(bytes.data() + offset);
            for (unsigned limb = 0; limb < 6; ++limb) {
                uint64_t expected = 0;
                for (unsigned b = 0; b < 8; ++b)
                    expected |= uint64_t(bytes[offset + limb*8 + b]) << (8*b);
                assert(wide[limb] == expected);
                if (limb < 4) assert(narrow[limb] == expected);
            }
        }
    }
"""
        source.write_text(CPP.replace('int main() {', decoder + 'int main() {' + wire_check))
        command = shlex.split(os.environ.get('CXX', 'c++')) + [
            '-std=c++17', '-O2', '-g', '-fsanitize=address,undefined',
            '-fno-omit-frame-pointer', '-I'+str(ROOT/'cuda'),
            '-I'+str(ROOT/'vendor/sppark'), str(source), '-o', str(binary)]
        subprocess.run(command, check=True)
        result = subprocess.run([str(binary)], input=''.join(rows), text=True,
                                capture_output=True, check=True)
    output = result.stdout.splitlines()
    assert len(output) == len(expected), (len(output), len(expected))
    for index, (got, want) in enumerate(zip(output, expected)):
        assert got.strip() == want, (index, rows[index], got, want)
    print(f'PASS {field_count} field cases across six fields and {len(rows)-field_count} Tom/Jerry group cases; '
          'production host arithmetic and constants; 4096 wire decodes across eight alignments; independent Python integers; ASan/UBSan.')


if __name__ == '__main__':
    main()
