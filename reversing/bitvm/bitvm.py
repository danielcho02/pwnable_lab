#!/usr/bin/env python3
"""bitvm 솔버.

chall 은 command 파일을 바이트코드로 읽어 도는 8비트 레지스터 VM 이다.
프로그램은 입력 68글자를 전부 스택에 쌓은 뒤, 하나씩 꺼내면서 글자마다

    r7 |= ((c & A) ^ B) | ((c | A) ^ C)

를 누적하고 마지막에 r0 = r7 로 끝낸다. main 은 r0 == 0 일 때만 Correct 다.
OR 누적이라 모든 글자가 독립적으로 두 식을 동시에 0 으로 만들어야 한다.

    c & A == B   그리고   c | A == C

A 가 1 인 자리는 c 가 B 를 따르고, A 가 0 인 자리는 c 가 C 를 따른다.
따라서 c = B | (C & ~A) 로 한 번에 정해진다. 스택이 LIFO 라 꺼내는 순서는
입력의 역순이므로, 복원한 글자들을 뒤집으면 플래그다.
"""
import sys

OPS = {0x20: ('HALT', 0), 0x21: ('PUTC', 1), 0x22: ('GETC', 0),
       0x23: ('LDI', 2), 0x24: ('MOV', 2), 0x25: ('AND', 3),
       0x26: ('OR', 3), 0x27: ('XOR', 3), 0x28: ('POP', 0),
       0x29: ('PUSH', 1)}

# POP 이후 한 글자를 처리하는 블록의 고정 형태.
# (니모닉, 피연산자) — None 은 블록마다 달라지는 즉시값 자리다.
BLOCK = [
    ('LDI', (1, None)), ('LDI', (2, None)), ('LDI', (3, None)),
    ('POP', ()),
    ('AND', (4, 0, 1)), ('XOR', (5, 2, 4)), ('OR', (7, 5, 7)),
    ('OR', (4, 0, 1)), ('XOR', (5, 3, 4)), ('OR', (7, 5, 7)),
]


def disassemble(code: bytes):
    ip, prog = 0, []
    while ip < len(code):
        op = code[ip]
        if op not in OPS:
            raise ValueError(f'{ip:#x}: 알 수 없는 opcode {op:#04x}')
        name, n = OPS[op]
        prog.append((name, tuple(code[ip + 1:ip + 1 + n])))
        ip += 1 + n
        if name == 'HALT':
            break
    return prog


def check_block(block, idx):
    """블록이 기대한 형태인지 확인하고 (A, B, C) 를 돌려준다."""
    for (name, ops), (want_name, want_ops) in zip(block, BLOCK):
        if name != want_name or len(ops) != len(want_ops):
            raise ValueError(f'블록 {idx}: {name}{ops} 가 형태에서 벗어난다')
        for got, want in zip(ops, want_ops):
            if want is not None and got != want:
                raise ValueError(f'블록 {idx}: {name}{ops} 가 형태에서 벗어난다')
    return block[0][1][1], block[1][1][1], block[2][1][1]


def solve(path: str) -> bytes:
    prog = disassemble(open(path, 'rb').read())

    body = [ins for ins in prog if ins[0] not in ('PUTC', 'GETC')]
    n_in = sum(1 for ins in prog if ins[0] == 'GETC')
    if body[-2:] != [('MOV', (0, 7)), ('HALT', ())]:
        raise ValueError('끝이 MOV r0, r7 / HALT 가 아니다')
    body = body[:-2]
    if len(body) != n_in * len(BLOCK):
        raise ValueError(f'블록 수가 입력 길이와 안 맞는다: {len(body)} vs {n_in}')

    chars = []
    for i in range(n_in):
        a, b, c = check_block(body[i * len(BLOCK):(i + 1) * len(BLOCK)], i)
        ch = b | (c & ~a & 0xFF)
        if (ch & a) != b or (ch | a) != c:
            raise ValueError(f'블록 {i}: 해가 없다 (A={a:#04x} B={b:#04x} C={c:#04x})')
        chars.append(ch)

    # 스택은 LIFO: 먼저 꺼낸 글자가 입력의 마지막 글자다.
    return bytes(reversed(chars))


if __name__ == '__main__':
    print(solve(sys.argv[1] if len(sys.argv) > 1 else 'command').decode())
