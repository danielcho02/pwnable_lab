#!/usr/bin/env python3
"""times 솔버.

main 의 파이프라인:

    seed1 = time(0); srand(seed1); k1 = md5(rand() + rand())
    buf[i] ^= k1[(4i+j) & 15]   for j in 0..3          (1)
    buf16[i] ^= g                                       (2)
    seed2 = time(0); srand(seed2); k2 = md5(rand() + rand())
    buf[i] ^= k2[(4i+j) & 15]   for j in 0..3          (3)
    buf32[i] = bitrev32(buf32[i])                       (4)
    memcmp(buf, TARGET, 41)

(1) 과 (3) 은 같은 초에 들어온 같은 키라 서로 상쇄되고, g 는 ptrace 체크가
통과하면 0 이 되어 (2) 도 사라진다. 남는 건 (4) 뿐이고 비트 반전은 자기
역함수라, 타깃을 그대로 한 번 더 반전하면 등록 코드가 나온다.
"""
import struct
import sys

from elftools.elf.elffile import ELFFile

TARGET_VA = 0x4020          # memcmp 두 번째 인자
TARGET_LEN = 0x29           # memcmp 길이 (41)
GLOBAL_VA = 0x4048          # 16비트 전역 키, 타깃의 41번째 바이트와 겹친다
PTRACE_MAGIC = 0x4D2        # init_array 의 imul rax, 1234


def read_va(path: str, va: int, size: int) -> bytes:
    """ELF 에서 가상주소 va 의 size 바이트를 꺼낸다."""
    with open(path, 'rb') as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            start = sec['sh_addr']
            if not start:
                continue
            if start <= va and va + size <= start + sec['sh_size']:
                return sec.data()[va - start:va - start + size]
    raise ValueError(f'0x{va:x} 를 담은 섹션이 없다')


def bitrev32(x: int) -> int:
    """0x174a: 32비트 비트 반전. 자기 자신이 역함수다."""
    x = ((x << 1) & 0xAAAAAAAA) | ((x >> 1) & 0x55555555)
    x = ((x << 2) & 0xCCCCCCCC) | ((x >> 2) & 0x33333333)
    x = ((x << 4) & 0xF0F0F0F0) | ((x >> 4) & 0x0F0F0F0F)
    x = ((x << 8) & 0xFF00FF00) | ((x >> 8) & 0x00FF00FF)
    return ((x << 16) | (x >> 16)) & 0xFFFFFFFF


def solve(path: str) -> bytes:
    target = read_va(path, TARGET_VA, TARGET_LEN)

    # 전역 키의 초기값은 1234 이고, 추적당하지 않으면 init_array 에서
    # 1234 와 XOR 되어 0 이 된다. 즉 (2) 단계는 항등이다.
    g_init = struct.unpack('<H', read_va(path, GLOBAL_VA, 2))[0]
    g = g_init ^ PTRACE_MAGIC
    if g:
        raise ValueError(f'전역 키가 0 이 아니다: {g:#06x}')

    # 전역 키의 하위 바이트가 타깃의 41번째 바이트다. 런타임에 0 이 되므로
    # 입력 문자열의 NUL 종단과 맞는다 => 등록 코드 길이는 40.
    code_len = TARGET_LEN - 1
    assert target[code_len] == (g_init & 0xFF)

    words = struct.unpack_from(f'<{code_len // 4}I', target)
    code = b''.join(struct.pack('<I', bitrev32(w)) for w in words)

    # (2) 를 명시적으로 되돌린다. g == 0 이라 실제로는 변화가 없다.
    if g:
        halves = struct.unpack(f'<{code_len // 2}H', code)
        code = b''.join(struct.pack('<H', h ^ g) for h in halves)
    return code


if __name__ == '__main__':
    binary = sys.argv[1] if len(sys.argv) > 1 else 'times'
    print(solve(binary).decode())
