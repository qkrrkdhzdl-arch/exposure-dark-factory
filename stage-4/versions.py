"""Version orders defined by Exposure, including its intentionally unusual wren order."""
import re
from functools import total_ordering

NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def part_compare(left, right):
    i = j = 0
    def order(char):
        if char == "~":
            return (0, "")
        if not char:
            return (1, "")
        if char.isalpha():
            return (2, char)
        return (3 if char == "." else 4, "")
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = left[i] if i < len(left) and not left[i].isdigit() else ""
            b = right[j] if j < len(right) and not right[j].isdigit() else ""
            if order(a) != order(b):
                return -1 if order(a) < order(b) else 1
            i += bool(a)
            j += bool(b)
        end_i, end_j = i, j
        while end_i < len(left) and left[end_i].isdigit():
            end_i += 1
        while end_j < len(right) and right[end_j].isdigit():
            end_j += 1
        a, b = int(left[i:end_i] or "0"), int(right[j:end_j] or "0")
        if a != b:
            return -1 if a < b else 1
        i, j = end_i, end_j
    return 0


@total_ordering
class Crane:
    def __init__(self, epoch, upstream, revision):
        self.epoch, self.upstream, self.revision = epoch, upstream, revision

    def compare(self, other):
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        return part_compare(self.upstream, other.upstream) or part_compare(self.revision, other.revision)

    def __eq__(self, other):
        return isinstance(other, Crane) and self.compare(other) == 0

    def __lt__(self, other):
        return self.compare(other) < 0

    def __hash__(self):
        # Equal text aliases must share hashes; plans use these only in small per-request maps.
        return hash(self.epoch)


def parse(text, ecosystem="plain"):
    if not isinstance(text, str) or not 1 <= len(text) <= 64 or ecosystem not in ECOSYSTEMS:
        raise ValueError("invalid version")
    if ecosystem == "plain":
        match = re.fullmatch(CORE, text)
        if match:
            return tuple(map(int, match.groups()))
    elif ecosystem == "wren":
        match = re.fullmatch(CORE + r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?", text)
        if match:
            pre = match[4]
            identifiers = []
            for item in pre.split(".") if pre is not None else []:
                if item.isdigit():
                    if not re.fullmatch(NUMBER, item):
                        raise ValueError("invalid numeric prerelease")
                    identifiers.append((1, int(item)))
                else:
                    identifiers.append((0, item))
            return tuple(map(int, match.groups()[:3])) + (1 if pre is None else 0, tuple(identifiers))
    elif ecosystem == "heron":
        match = re.fullmatch(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?", text)
        if match:
            release = tuple(map(int, match[2].split(".")))
            kinds = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
            return (int(match[1] or 0), release + (0,) * (5 - len(release)), kinds[match[3]], int(match[4] or 0))
    else:
        match = re.fullmatch(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?", text)
        if match and all(len(run) <= 9 for run in re.findall(r"[0-9]+", match[2] + "/" + (match[3] or "0"))):
            return Crane(int(match[1] or 0), match[2], match[3] or "0")
    raise ValueError("invalid version")
