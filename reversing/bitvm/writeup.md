# ✏️ bitvm

> Category: reversing

## 📄 Vulnerability & Code Analysis

배포 파일이 둘이다. stripped PIE 바이너리 `chall`과, `file`이 `data`라고만 말해 주는 `command`.

```text
chall:   ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
command: data
```

```text
$ ./chall command
This is a mini VM to check the flag!
Input: AAAA
Wrong.
```

`chall`은 해석기고 `command`가 프로그램이다. 플래그 검사 로직은 바이너리가 아니라 바이트코드 쪽에 있다.

### main — 0x1671

```c
if (argc != 2) { puts("Usage: ./chall command_file"); return 0; }
if (load_file(argv[1]) == 1) return 0;          // 0x1229
puts(run_vm() ? "Wrong." : "Correct!!!");       // 0x1341
```

`load_file`은 `command`를 0x4040 버퍼로 읽는다. 5000바이트(`0x1387`)를 넘으면 `Command too large`로 거절한다.

판정은 **VM의 리턴값이 0이냐**다.

### VM — 0x1341

전역 세 개로 돌아간다.

```text
0x4040  코드 버퍼
0x53e0  스택
0x6768  ip
0x676c  sp
```

레지스터는 `main` 프레임의 `[rbp-0x10]`, 바이트 배열이다. 디스패치는 `cmp BYTE PTR [rbp-0x11], 0x2X` 사슬이고, 구현된 opcode는 열 개다.

| opcode | 형식 | 동작 |
|---|---|---|
| `0x20` | — | `return r0` |
| `0x21` | `imm` | `putchar(imm)` |
| `0x22` | — | `push(getchar())` |
| `0x23` | `d, imm` | `r[d] = imm` |
| `0x24` | `d, s` | `r[d] = r[s]` |
| `0x25` | `d, a, b` | `r[d] = r[a] & r[b]` |
| `0x26` | `d, a, b` | `r[d] = r[a] \| r[b]` |
| `0x27` | `d, a, b` | `r[d] = r[a] ^ r[b]` |
| `0x28` | — | `r0 = pop()` |
| `0x29` | `s` | `push(r[s])` |

산술이 AND/OR/XOR뿐이다. 덧셈도, 분기도, 반복도 없다. 문제 이름 그대로 비트 연산만 있는 VM이다.

분기가 없다는 게 중요하다. 제어 흐름이 입력에 따라 갈라지지 않으므로 바이트코드는 그냥 한 줄짜리 식이고, 실행해 보지 않고 읽는 것만으로 전부 복원된다.

### command 디스어셈블

opcode 길이가 전부 고정이라 선형 스윕으로 풀린다.

```text
banner: 'This is a mini VM to check the flag!\nInput: '
getchar count: 68
instr count: 682
```

앞은 `0x21`로 배너를 한 글자씩 찍고, `0x22`가 68번 이어진다. **입력을 68글자 받아 스택에 전부 쌓아 두고** 본문으로 들어간다.

본문은 열 개짜리 블록 68개에 꼬리 둘(`682 = 68 * 10 + 2`)이다. 첫 블록은 이렇다.

```text
009c: LDI r1, 0xf3
009f: LDI r2, 0x71
00a2: LDI r3, 0xff
00a5: POP r0
00a6: AND r4, r0, r1
00aa: XOR r5, r2, r4
00ae: OR  r7, r5, r7
00b2: OR  r4, r0, r1
00b6: XOR r5, r3, r4
00ba: OR  r7, r5, r7
```

```text
09a4: MOV r0, r7
09a7: HALT
```

상수 `(A, B, C)`만 블록마다 다르고 나머지는 전부 같다. 글자 `c` 하나당

```c
r7 |= ((c & A) ^ B) | ((c | A) ^ C);
```

이고 마지막에 `r0 = r7`이다.

### 취약점

누적이 **OR**다. `r0 == 0`이 되려면 68개 항이 전부 0이어야 하고, 한 글자라도 틀리면 다른 글자가 메워 줄 수 없다. 글자끼리 섞이는 자리가 없으니 68글자가 각각 독립적인 문제로 쪼개진다.

그리고 각 글자의 조건은 연립식 두 개다.

```text
c & A == B
c | A == C
```

비트 단위로 보면 해가 하나로 떨어진다.

- `A`의 비트가 1인 자리: `c & A`가 `c`를 그대로 드러내므로 그 자리의 `c`는 `B`를 따른다.
- `A`의 비트가 0인 자리: `c | A`가 `c`를 그대로 드러내므로 그 자리의 `c`는 `C`를 따른다.

```c
c = B | (C & ~A);
```

전수조사조차 필요 없다. 애초에 AND/OR로 가린 값은 되돌릴 수 없어야 정상인데, **같은 글자에 대해 AND 결과와 OR 결과를 둘 다 흘린 게 문제다.** AND는 `A`가 1인 자리의 정보를, OR는 `A`가 0인 자리의 정보를 남긴다. 둘을 합치면 모든 비트가 복원된다. 한쪽만 있었으면 정보가 절반 날아가 해가 여러 개였을 것이다.

마지막으로 순서다. 입력은 `0x22` 68개로 **전부 스택에 쌓인 뒤** `POP`으로 꺼내 쓰인다. 스택은 LIFO니 첫 블록이 보는 글자는 입력의 **마지막** 글자다. 복원한 수열을 뒤집어야 플래그가 된다.

실제로 첫 블록 `(A, B, C) = (0xf3, 0x71, 0xff)`를 풀면 `c = 0x71 | (0xff & 0x0c) = 0x7d`, `}`가 나온다. 플래그의 마지막 글자다.

## 🗡️ Exploit / Solver Strategy

1. `command`를 선형 스윕으로 디스어셈블한다. opcode 길이가 고정이라 분기 추적이 필요 없다.
2. `PUTC`/`GETC`를 걷어내고 남은 본문을 열 개씩 끊어 블록으로 나눈다. 꼬리가 `MOV r0, r7` / `HALT`인지, 블록 수가 `GETC` 수와 맞는지 확인한다.
3. 각 블록이 기대한 형태인지 레지스터 번호까지 대조하고 `(A, B, C)`만 뽑는다.
4. `c = B | (C & ~A)`로 글자를 정하고, `c & A == B`와 `c | A == C`를 다시 넣어 검산한다.
5. 68글자를 뒤집는다.

블록 형태를 상수로 박아 두고 대조하는 이유는, 중간에 한 블록이라도 다른 모양이면 조용히 틀린 답을 내는 대신 예외로 멈추게 하려는 것이다.

## 💻 Final Payload or Solver

[bitvm.py](bitvm.py) 참고. 핵심은 네 줄이다.

```python
a, b, c = check_block(body[i * 10:(i + 1) * 10], i)
ch = b | (c & ~a & 0xFF)
assert (ch & a) == b and (ch | a) == c
return bytes(reversed(chars))
```

## 🏳️ cat flag

```text
$ echo "DH{aaaa}" | ./chall command
This is a mini VM to check the flag!
Input: Wrong.

$ python bitvm.py | ./chall command
This is a mini VM to check the flag!
Input: Correct!!!
```

```text
DH{<FLAG_REDACTED>}
```

`DH{` + 64자리 hex + `}` = 68글자로, `0x22`가 68번 나온 것과 맞는다.
