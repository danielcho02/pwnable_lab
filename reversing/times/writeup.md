# ✏️ times

> Category: reversing

## 📄 Vulnerability & Code Analysis

배포 파일은 stripped PIE 바이너리 하나다.

```text
times: ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
```

그냥 실행하면 아무것도 못 한다.

```text
$ ./times
Not yet !!! Please wait more time.
```

문자열은 다섯 개뿐이고, 임포트에 `time`, `srand`, `rand`, `ptrace`가 같이 들어 있다.

```text
Not yet !!! Please wait more time.
%s [registration code]
Welcome to registration center
Registration done !
Registration failed..
```

### init_array — 0x17d0

`.init_array`에 `main`보다 먼저 도는 함수가 하나 더 걸려 있다.

```text
Contents of section .init_array:
 3d40 00130000 00000000 d0170000 00000000
```

0x17d0이 그 두 번째 항목이고, 하는 일이 두 가지다.

```asm
17dd:  call   time@plt
17e2:  cmp    rax,0x71ca77ff
17e8:  jg     1800
17ea:  lea    rdi,[rip+0xa2f]        ; "Not yet !!! Please wait more time."
17f1:  call   puts@plt
17fb:  call   exit@plt
1800:  mov    ecx,0x6563             ; 'ce'
1805:  mov    edx,0x6172             ; 'ar'
180a:  mov    esi,0x7470             ; 'pt'
180f:  mov    edi,0x0                ; PTRACE_TRACEME
1819:  call   ptrace@plt
181e:  add    rax,0x1
1822:  imul   rax,rax,0x4d2          ; 1234
1829:  mov    edx,eax
182b:  movzx  eax,WORD PTR [rip+0x2816]   ; g @ 0x4048
1832:  xor    eax,edx
1834:  mov    WORD PTR [rip+0x280d],ax
```

앞쪽은 시간 게이트다. `0x71ca77ff`는 1908954623, 2030년 6월이다. 그때까지는 `exit(0)`이라 분석하려면 시계를 넘겨야 한다.

뒤쪽이 안티디버깅이다. `ptrace(PTRACE_TRACEME, ...)`는 정상 실행에서 0, 이미 추적당하는 중이면 -1을 돌려준다. 거기에 1을 더하면 각각 1과 0이 되고, 1234를 곱하면 1234 또는 0이 된다. 그 값을 16비트 전역 `g`(0x4048)와 XOR한다.

`g`의 초기값이 `.data`에 박혀 있다.

```text
 4040 4cecc666 4c46864c d204
```

리틀엔디안으로 `0x04d2`, 즉 1234다. 그러니까 **추적당하지 않으면 `g`는 0이 되고, 디버거에 물리면 1234로 남는다.** 세 번째 인자로 `pt`/`ar`/`ce`를 흘려 둔 건 `ptrace` 호출을 눈에 띄게 하려는 장식이다.

### main — 0x183e

```c
if (argc != 2) { printf("%s [registration code]", argv[0]); return 1; }
char *s = strdup(argv[1]);
int L = strlen(s);
puts("Welcome to registration center");

srand(time(0)); int r1 = rand() + rand();
md5_expand(&r1, 4, key);                                  // (1) 키 유도
for (int i = 0; i < L; i++)                               // (2)
    for (int j = 0; j < 4; j++)
        s[i] ^= key[(4 * i + j) & 0xF];

for (int i = 0; i < L / 2; i++)                           // (3)
    ((uint16_t *)s)[i] ^= g;

srand(time(0)); int r2 = rand() + rand();
memset(key, 0, 16);
md5_expand(&r2, 4, key);                                  // (4) 키 재유도
for (int i = 0; i < L; i++)                               // (5)
    for (int j = 0; j < 4; j++)
        s[i] ^= key[(4 * i + j) & 0xF];

for (int i = 0; i < L / 4; i++)                           // (6)
    ((uint32_t *)s)[i] = bitrev32(((uint32_t *)s)[i]);

puts(memcmp(s, TARGET, 0x29) ? "Registration failed.." : "Registration done !");
```

0x13ad의 키 유도 함수는 상태를 `0x67452301 / 0xefcdab89 / 0x98badcfe / 0x10325476`으로 잡고 `0x80` 패딩을 붙인다. MD5다. 4바이트 시드를 넣어 16바이트 키를 뽑는다.

0x174a는 32비트 비트 반전이다.

```asm
1758:  add eax,eax / and 0xaaaaaaaa      ; 인접 비트 교환
1773:  shl eax,0x2 / and 0xcccccccc      ; 2비트 쌍 교환
1790:  shl eax,0x4 / and 0xf0f0f0f0      ; 니블 교환
17ad:  shl eax,0x8 / and 0xff00ff00      ; 바이트 교환
17c7:  rol DWORD PTR [rbp-0x4],0x10      ; 상하위 반워드 교환
```

### 취약점

`rand`가 섞여 있어서 시드를 복원해야 하는 문제처럼 보이지만, 그럴 필요가 없다.

**(2)와 (5)가 서로 지운다.** 두 블록은 완전히 같은 XOR이고, 사이에 낀 `srand(time(0))`도 같은 초 안이면 같은 시드라 `key`가 같은 값으로 다시 만들어진다. 같은 값으로 두 번 XOR하면 원래대로 돌아온다. 시드가 뭔지는 아무 상관이 없고, 초 경계를 걸치는 드문 경우에만 깨진다.

**(3)도 사라진다.** 추적당하지 않는 정상 실행에서 `g`는 0이므로 XOR이 항등이다. 안티디버깅은 분석을 막는 장치면서, 동시에 정상 경로에서는 변환 한 단계를 통째로 없애는 역할을 한다.

남는 건 (6)뿐이다. 그리고 비트 반전은 자기 자신이 역함수다. 결국

```text
TARGET32[i] == bitrev32(code32[i])      ->      code32[i] = bitrev32(TARGET32[i])
```

한 번 더 반전하면 끝난다.

### 41바이트와 40바이트

`memcmp` 길이는 `0x29`, 즉 41이다. 그런데 타깃은 0x4020에서 시작하니 마지막 바이트가 0x4048, **전역 `g`의 하위 바이트와 겹친다**. 런타임에 `g`가 0이 되므로 41번째 비교 대상은 `0x00`이다.

그 자리에 `0x00`을 넣으려면 입력 문자열의 NUL 종단이 와야 하고, 그러려면 코드 길이가 40이어야 한다. 실제로 `L = 40`이면 (3)은 20워드(바이트 0~39), (6)은 10워드(바이트 0~39)만 건드리므로 41번째 바이트는 `strdup`이 붙인 NUL 그대로 남는다. 길이와 안티디버깅 결과가 한 바이트에서 맞물리는 구조다.

## 🗡️ Exploit / Solver Strategy

1. ELF에서 0x4020의 41바이트(`memcmp` 타깃)와 0x4048의 16비트(`g` 초기값)를 읽는다.
2. `g_init ^ 1234 == 0`인지 확인한다. 0이어야 (3)이 항등이고, 아니면 전제가 틀린 것이다.
3. 타깃 앞 40바이트를 리틀엔디안 `uint32` 열 개로 보고 각각 비트 반전한다.
4. 이어 붙이면 등록 코드 40자다.

상수를 손으로 받아 적지 않고 바이너리에서 직접 긁었다. 41번째 바이트가 `g`의 하위 바이트와 같은지도 솔버에서 단언으로 확인한다.

## 💻 Final Payload or Solver

[times.py](times.py) 참고. 핵심은 이것뿐이다.

```python
target = read_va(path, 0x4020, 0x29)
words = struct.unpack_from('<10I', target)
code = b''.join(struct.pack('<I', bitrev32(w)) for w in words)
```

## 🏳️ cat flag

시간 게이트가 2030년이라 그냥은 안 돈다. 검증용으로 `time()`만 가로채는 공유 라이브러리를 하나 만들어 끼웠다 — [faketime_shim.c](faketime_shim.c).

```bash
gcc -shared -fPIC -o faketime_shim.so faketime_shim.c
LD_PRELOAD=./faketime_shim.so ./times $(python3 times.py)
```

```text
$ ./times a20f...2ab2
Not yet !!! Please wait more time.

$ LD_PRELOAD=./faketime_shim.so ./times AAAA
Welcome to registration center
Registration failed..

$ LD_PRELOAD=./faketime_shim.so ./times a20f...2ab2
Welcome to registration center
Registration done !
```

안티디버깅도 그대로 확인된다. 같은 코드를 gdb 아래에서 돌리면 `g`가 1234로 남아 (3)이 살아나므로 실패한다.

```text
$ LD_PRELOAD=./faketime_shim.so gdb -q -batch -ex 'run a20f...2ab2' ./times
Welcome to registration center
Registration failed..
```

등록 코드가 곧 플래그다.

```text
DH{<FLAG_REDACTED>}
```

`rand`와 `srand`를 눈에 띄게 깔아 두고 정작 그 결과가 상쇄되게 짜 둔 게 이 문제의 전부다. 난수가 보이면 시드부터 복원하려 드는 반사신경을 노린 구성이고, 변환을 순서대로 적어 놓고 상쇄되는 쌍을 먼저 지우면 남는 건 비트 반전 한 줄이다.
