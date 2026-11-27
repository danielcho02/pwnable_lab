# ✏️ crossing

> Category: reversing

## 📄 Vulnerability & Code Analysis

배포 파일은 둘이다.

```text
main:               ELF 64-bit LSB pie executable, x86-64, stripped
flag.jpg.crossing:  data, 1846881 bytes
```

`main`은 인자 하나를 받아 `<input>.crossing`을 만드는 암호화기다. 문자열은 `How to use: %s <input_file>`과 `%s.crossing` 둘뿐이고, 임포트는 `fopen/fread/fwrite/fseek/ftell/calloc/memset/getrandom`이다. `getrandom`이 들어 있다는 건 키가 아니라 **배치가 무작위**라는 뜻이고, 복호화 키를 찾을 일이 아니라 구조를 되읽어야 하는 문제라는 신호다.

### main — 0x1664

```asm
1714:  call   1180 <ftell@plt>        ; rbx = 입력 파일 크기
1734:  imul   eax,ebx,0x64            ; eax = size * 100
1741:  add    ebx,0x1
1744:  mov    ebp,ebx
1746:  imul   ebp,ebx                 ; ebp = ebx * ebx
1749:  cmp    ebp,eax
174b:  jl     1741                    ; ebx*ebx >= size*100 될 때까지
1758:  call   1170 <calloc@plt>       ; grid = calloc(N*N, 1)
```

격자 한 변 `N`은 `N*N >= filesize*100`을 만족하는 최소값이다. 즉 출력 파일은 항상 완전제곱 크기이고, 원본 바이트당 격자 100칸이 할당된다. 이어서 배치 함수를 부르고, 실패(0 반환)하면 격자를 `memset`으로 밀고 다시 시도한다.

```asm
17b3:  call   1591                    ; place_all(N, grid, filesize, fp)
17b8:  test   eax,eax
17ba:  je     1798                    ; 실패 → memset 후 재시도
17ca:  call   11d0 <fwrite@plt>       ; grid 전체를 그대로 기록
```

출력은 격자 그 자체다. 별도의 헤더도 XOR도 없다.

### place_all — 0x1591

```asm
15e1:  call   1120 <fread@plt>        ; 1바이트
15f1:  shr    cl,0x4                  ; 상위 니블
15fe:  call   1364                    ; place_word(N, grid, i,   하위 4비트)
160f:  and    ecx,0xf                 ; 하위 니블
1611:  or     edx,0x1                 ; 인덱스 i+1
1619:  call   1364
1622:  add    ebx,0x2                 ; i += 2, 총 filesize*2회
```

파일을 니블 단위로 쪼개 `i = 0 .. 2*filesize-1` 순번을 붙인다. 각 니블이 격자에 놓이는 "단어" 하나가 된다.

### place_word — 0x1364

단어 바이트열을 스택 버퍼에 조립한다. 먼저 순번을 253진수로 적는다.

```asm
13c7:  imul   rax,rax,0xffffffff81848da9
13ce:  shr    rax,0x20
13e1:  imul   r9d,eax,0xfd             ; 0xfd = 253
13e8:  sub    edx,r9d                  ; 나머지
13eb:  add    edx,0x2                  ; 자릿값 + 2
13ee:  mov    BYTE PTR [r8+rdi*1],dl
```

`index+1`을 253진수 리틀엔디언으로 쪼개고 각 자리에 2를 더한다. 자릿값 범위가 `0x02..0xFE`로 고정되어 구분자 `0xFF`, 채움값 `0x01`과 절대 겹치지 않는다. 그 앞뒤로 `0xFF`를 두고(`buf[0]`, `buf[esi]`), 니블 값만큼 `0x01`을 채운 뒤 다시 `0xFF`로 닫는다.

```asm
141f:  mov    BYTE PTR [rax+0x1],0x1
1423:  add    rax,0x1
1427:  cmp    rax,rdx
142a:  jne    141f                     ; do-while → 0x01 개수 = nibble+1
1438:  mov    BYTE PTR [rsp+rax*1+0x10],0xff
```

루프가 do-while이라 니블 0도 `0x01` 하나를 쓴다. 정리하면 단어 하나는 이렇다.

```text
FF | base253(index+1) 각 자리 +2, little-endian | FF | 0x01 × (nibble+1) | FF
```

배치는 크로스워드 방식이다. 최대 100회(`mov DWORD PTR [rsp+0xc],0x64`) 시도하며 행/열 좌표와 방향을 `getrandom` 기반 난수(0x12E9의 `rand_range`)로 뽑고, 단어를 한 칸씩 훑으며 겹침을 검사한다.

```asm
14c3:  test   cl,cl
14c5:  je     14d3                     ; 빈 칸(0)이면 통과
14ce:  cmp    ecx,r8d
14d1:  jne    14fe                     ; 값이 다르면 이 시도 실패
```

`esi`가 0이면 인덱스를 1씩(가로), 아니면 `N`씩(세로) 증가시킨다. 핵심은 **겹침이 같은 값일 때만 허용된다**는 점이다. 나중에 놓인 단어가 먼저 놓인 단어를 덮어써도 값이 같으므로, 모든 단어는 격자에서 원형 그대로 남는다.

## 🗡️ Exploit / Solver Strategy

난수 시드를 복원할 필요가 없다. 배치가 무작위여도 단어 자체는 무손상이므로, 격자의 모든 행과 열에서 단어 패턴을 찾아 읽으면 된다.

1. `flag.jpg.crossing`은 1846881 = 1359², 즉 `N = 1359`.
2. 행 1359개와 열 1359개를 각각 바이트열로 만든다. 단어는 한 줄 안에 전부 들어가므로(`b + L <= N`) 줄 경계를 넘지 않는다.
3. 각 줄에서 정규식 `\xff([\x02-\xfe]+)\xff(\x01+)\xff`를 전방탐색으로 찾는다. 전방탐색을 쓰는 이유는 인접 단어가 `0xFF`를 공유할 때 비겹침 매칭이 하나를 먹어버리기 때문이다.
4. 첫 그룹을 253진수로 역산해 `index`를, 둘째 그룹 길이 `-1`로 니블 값을 얻는다.

한 가지 함정이 있다. 단어를 닫는 `0xFF` 칸을 다른 단어가 교차로 점유하고, 그 바로 뒤 칸에 또 다른 단어의 `0x01`이 놓이면 `0x01` 런이 실제보다 길게 보인다. 반대 방향 — 런이 짧아지는 경우 — 는 불가능하다. 런 중간에 `0xFF`가 끼려면 값이 다른 겹침이 일어나야 하는데 그게 금지돼 있기 때문이다. 따라서 같은 인덱스에서 여러 관측이 나오면 **최솟값이 참값**이다. 실제로 인덱스 80에서 1과 0이 함께 관측됐고, 최솟값 규칙으로 해소된다.

마지막으로 니블을 짝지어 `byte[j] = nib[2j] << 4 | nib[2j+1]`로 복원한다.

## 💻 Final Payload or Solver

`crossing.py`:

```python
BASE, DIGIT_BIAS = 253, 2
PATTERN = re.compile(rb'(?=\xff([\x02-\xfe]+)\xff(\x01+)\xff)', re.DOTALL)

def harvest(line, nibbles):
    for m in PATTERN.finditer(line):
        idx = decode_digits(m.group(1)) - 1
        nib = len(m.group(2)) - 1
        if idx < 0 or nib > 0xF:
            continue
        prev = nibbles.get(idx)
        nibbles[idx] = nib if prev is None else min(prev, nib)

def solve(path):
    grid = open(path, 'rb').read()
    n = int(math.isqrt(len(grid)))
    rows = [grid[r * n:(r + 1) * n] for r in range(n)]
    cols = [bytes(grid[r * n + c] for r in range(n)) for c in range(n)]
    nibbles = {}
    for line in rows + cols:
        harvest(line, nibbles)
    count = len(nibbles)
    return bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1]
                 for i in range(count // 2))
```

실행하면 18447바이트가 나오고, `N` 유도식이 예측한 범위(18442 ~ 18468)와 일치한다.

```text
$ /home/daniel/dreamhack/.venv/bin/python3 crossing.py flag.jpg.crossing flag.jpg
[+] 18447 bytes -> flag.jpg

$ file flag.jpg
flag.jpg: JPEG image data, JFIF standard 1.01, baseline, precision 8, 320x204, components 3
```

복원한 `flag.jpg`를 원본 `main`에 다시 넣어 왕복 검증했다. 같은 1846881바이트가 나오고, 그 결과를 솔버에 넣으면 바이트 단위로 동일한 JPEG가 돌아온다.

```text
$ ./main flag.jpg
$ python3 crossing.py flag.jpg.crossing roundtrip.jpg
[+] 18447 bytes -> roundtrip.jpg
$ cmp flag.jpg roundtrip.jpg && echo ROUNDTRIP OK
ROUNDTRIP OK
```

## 🏳️ cat flag

복원된 JPEG는 횡단보도(crossing) 사진이고, 그 위에 플래그가 적혀 있다.

```text
DH{<FLAG_REDACTED>}
```
