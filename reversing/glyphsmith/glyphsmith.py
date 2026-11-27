from fontTools.ttLib import TTFont
import re

font = TTFont("challenge.otf")
font.saveXML("challenge.ttx")

with open("challenge.ttx", "r", encoding="utf-8") as f:
    data = f.read()

# 1. 일반 문자 -> pua glyph 치환표 추출
subs = re.findall(r'<Substitution in="([^"]+)" out="(puaE[0-9A-F]+)"', data)

name_to_char = {}
for ch, pua in subs:
    table = {
        "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
        "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
        "underscore": "_"
    }
    name_to_char[pua] = table.get(ch, ch)

# 2. ligature에 숨겨진 pua sequence 추출
m = re.search(r'<LigatureSet glyph="(puaE[0-9A-F]+)">\s*<Ligature components="([^"]+)" glyph="puaE100"', data)

first = m.group(1)
components = m.group(2).split(",")

# 3. 첫 글자 + 나머지 component 복호화
result = name_to_char[first] + "".join(name_to_char[x] for x in components)

print(result)
print(f"DH{{{result}}}")