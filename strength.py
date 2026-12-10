"""strength.py: rates a password the way an attacker would try to guess it.

Done for you: loading the practice files, spotting common words, keyboard rows, repeats, years and
breached passwords, turning bits into a time, and analyse(), which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from multiprocessing import pool
from pathlib import Path

DATA = Path(__file__).resolve().parent / 'data'

POLICY = {
    'min_length': 12,          # characters
    'need_lower': True,        # a to z
    'need_upper': True,        # A to Z
    'need_digit': True,        # 0 to 9
    'need_symbol': True,       # anything else, such as ! # @ or a space
    'passphrase_length': 20,   # a password this long does not need the four kinds above
}

# Guesses a second: offline is about one graphics card against a fast hash such as MD5; online is a login
# form that locks the account for 15 minutes after 5 wrong tries (20 tries an hour).
RATES = {'offline': 1e11, 'online': 20 / 3600}

CLASSES = [(80, 'Exceptional'), (60, 'Strong'), (40, 'Moderate'), (0, 'Weak')]


@dataclass
class Match:
    """One part of a password and how many guesses that part costs an attacker."""
    start: int                 # index of its first character
    end: int                   # index just after its last character, as in password[start:end]
    kind: str                  # word, sequence, repeat, keyboard, year, breached or brute force
    guesses: float
    detail: str = ''           # for example 'swapped' when a word had look-alike symbols in it


@dataclass
class Report:
    """What analyse() found. It never keeps the password itself."""
    length: int
    charset_bits: float
    bits: float
    strength: str
    breached: bool
    problems: list[str]
    parts: list[Match]
    advice: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------ practice files (done)
def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')]


def load_ranked(path: Path) -> dict[str, int]:
    """{entry: rank}: the first line is rank 1, the most likely guess."""
    ranked: dict[str, int] = {}
    for rank, entry in enumerate(_lines(path), 1):
        ranked.setdefault(entry, rank)
    return ranked


WORDS = load_ranked(DATA / 'common-words.txt')
BREACHED = load_ranked(DATA / 'breached-sample.txt')


def char_kind(ch: str) -> tuple[str, int]:
    """The kind of one character and how many characters that kind has."""
    if 'a' <= ch <= 'z':
        return 'lower', 26
    if 'A' <= ch <= 'Z':
        return 'upper', 26
    if '0' <= ch <= '9':
        return 'digit', 10
    if ' ' <= ch <= '~':
        return 'symbol', 33
    return 'other', 100        # letters and signs beyond plain ASCII, such as é or ₹


# ------------------------------------------------------------------------------ TODO 1: the policy
def check_policy(password: str, username: str = '', policy: dict = POLICY) -> list[str]:
    """Every rule the password breaks, as advice a person can act on. An empty list means it meets the
    policy. A password of policy['passphrase_length'] characters or more skips the four kinds."""
    problems = []

    if len(password) < policy['min_length']:
        problems.append(f"Use at least {policy['min_length']} characters")
    if len(password) < policy['passphrase_length']:
        if policy['need_lower'] and not any(c.islower() for c in password):
            problems.append("Add a lowercase letter")

        if policy['need_upper'] and not any(c.isupper() for c in password):
            problems.append("Add an uppercase letter")

        if policy['need_digit'] and not any(c.isdigit() for c in password):
            problems.append("Add a digit")

        if policy['need_symbol'] and not any(not c.isalnum() for c in password):
            problems.append("Add a symbol")
    if username and username.casefold() in password.casefold():
        problems.append("Do not include your username")
    return problems
# ------------------------------------------------------------------------------ TODO 2: the naive estimate
def charset_bits(password: str) -> float:
    """length x log2(pool): pool adds up the size of every kind of character the password uses.
    This is what most simple strength meters show. 0.0 for an empty password."""
  
    if not password:
        return 0.0

    kinds = {char_kind(c)[0]: char_kind(c)[1] for c in password}
    pool = sum(kinds.values())
    return len(password) * math.log2(pool)

# ------------------------------------------------------------------------------ patterns (done)
LEET = {'4': 'a', '@': 'a', '8': 'b', '3': 'e', '6': 'g', '1': 'il', '!': 'i', '0': 'o', '$': 's', '5': 's',
        '7': 't', '+': 't', '2': 'z'}
KEY_ROWS = ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./']


def _plain_forms(piece: str) -> list[str]:
    """piece in lowercase with look-alike symbols turned back into letters ('1' can be i or l)."""
    forms = ['']
    for ch in piece.lower():
        options = LEET.get(ch, ch)
        forms = [f + o for f in forms for o in options][:16]
    return forms


def _case_variants(piece: str) -> int:
    upper = sum(ch.isupper() for ch in piece)
    if upper == 0:
        return 1
    if upper == len(piece) or (upper == 1 and piece[0].isupper()):
        return 2
    return min(2 ** upper, 1024)


def find_words(password: str, words: dict[str, int] = WORDS) -> list[Match]:
    """Common words anywhere in the password, in any case, with look-alike symbols such as @ for a."""
    found = []
    for i in range(len(password)):
        for j in range(i + 3, len(password) + 1):
            piece = password[i:j]
            for form in _plain_forms(piece):
                if form in words:
                    swapped = sum(ch.lower() not in 'abcdefghijklmnopqrstuvwxyz' for ch in piece)
                    guesses = words[form] * _case_variants(piece) * 2 ** min(swapped, 4)
                    found.append(Match(i, j, 'word', guesses, 'swapped' if swapped else ''))
                    break
    return found


def find_keyboard(password: str) -> list[Match]:
    """Four or more neighbouring keys from one row, either way: qwer, poiu, asdf, 7890."""
    found, low = [], password.lower()
    for i in range(len(low)):
        best = 0
        for row in KEY_ROWS:
            for line in (row, row[::-1]):
                j = i
                while j < len(low) and low[i:j + 1] in line:
                    j += 1
                best = max(best, j - i)
        if best >= 4:
            found.append(Match(i, i + best, 'keyboard', 100 * best))
    return found


def find_repeats(password: str) -> list[Match]:
    """One character three or more times in a row: aaa, 1111, !!!."""
    found, i = [], 0
    while i < len(password):
        j = i
        while j < len(password) and password[j] == password[i]:
            j += 1
        if j - i >= 3:
            found.append(Match(i, j, 'repeat', char_kind(password[i])[1] * (j - i)))
        i = j
    return found


def find_years(password: str) -> list[Match]:
    """Four digits that read as a year from 1900 to 2039."""
    return [Match(i, i + 4, 'year', 140) for i in range(len(password) - 3)
            if password[i:i + 4].isdigit() and 1900 <= int(password[i:i + 4]) <= 2039]


# ------------------------------------------------------------------------------ TODO 3: sequences

    """Runs of three or more characters that go up or down by one each time, inside one kind: abc, 4321,
    XYZ. A run that starts at a, z, 0, 1 or 9 (or A, Z) has 4 likely starts; other digits 10, other
    letters 26. guesses = starts x length, doubled for a run that goes down. The last character of one
    run may start the next: 1234321 holds 1234 and 4321."""
    
def find_sequences(password: str) -> list[Match]:
    matches = []
    start = 0

    while start < len(password) - 1:
        kind = char_kind(password[start])[0]
        difference = ord(password[start + 1]) - ord(password[start])

        if (char_kind(password[start + 1])[0] != kind
                or difference not in (1, -1)):
            start += 1
            continue

        direction = difference
        end = start + 2

        while end < len(password):
            next_kind = char_kind(password[end])[0]
            next_difference = ord(password[end]) - ord(password[end - 1])

            if next_kind != kind or next_difference != direction:
                break

            end += 1

        length = end - start

        if length >= 3:
            first = password[start]

            if first in 'az019AZ':
                starts = 4
            elif kind == 'digit':
                starts = 10
            elif kind in ('lower', 'upper'):
                starts = 26
            elif kind == 'symbol':
                starts = 33
            else:
                starts = 100

            guesses = starts * length

            if direction == -1:
                guesses *= 2

            matches.append(
                Match(start, end, 'sequence', guesses)
            )

        start = end - 1 if length >= 3 else start + 1

    return matches



def all_matches(password: str) -> list[Match]:
    found = find_words(password) + find_keyboard(password) + find_repeats(password) + find_years(password)
    found += find_sequences(password)
    if password in BREACHED:
        found.append(Match(0, len(password), 'breached', BREACHED[password]))
    return found


# ------------------------------------------------------------------------------ TODO 4: the cheapest cover

    """The cheapest way to guess the whole password: a chain of matches and single characters (each
    costs char_kind()[1] guesses, as "brute force") from the first character to the last.
    Returns (bits, parts): bits = log2 of the total guesses (the product of the parts' guesses), and the
    parts in order. Join neighbouring brute-force characters into one part."""
    
def cheapest_cover(password: str, matches: list[Match]) -> tuple[float, list[Match]]:
    n = len(password)

    best = [math.inf] * (n + 1)
    paths = [[] for _ in range(n + 1)]

    best[0] = 0.0

    for i in range(n):
        if best[i] == math.inf:
            continue

        # Option 1: Guess this character individually
        pool = char_kind(password[i])[1]
        cost = math.log2(pool)

        if best[i] + cost < best[i + 1]:
            best[i + 1] = best[i] + cost
            paths[i + 1] = paths[i] + [
                Match(i, i + 1, 'brute force', pool)
            ]

        # Option 2: Use a recognised pattern
        for match in matches:
            if match.start == i and match.end <= n and match.guesses > 0:
                cost = math.log2(match.guesses)
                new_cost = best[i] + cost

                if new_cost < best[match.end]:
                    best[match.end] = new_cost
                    paths[match.end] = paths[i] + [match]

    # Combine neighbouring brute-force characters
    parts = []

    for part in paths[n]:
        if (parts and parts[-1].kind == 'brute force'
                and part.kind == 'brute force'):
            previous = parts.pop()
            parts.append(
                Match(
                    previous.start,
                    part.end,
                    'brute force',
                    previous.guesses * part.guesses
                )
            )
        else:
            parts.append(part)

    return best[n], parts



# ------------------------------------------------------------------------------ TODO 5: the strength class

    """Weak below 40 bits, Moderate from 40, Strong from 60, Exceptional from 80 (see CLASSES).
    A password on the breach list is always Weak, whatever its bits."""
    
def classify(bits: float, breached: bool = False) -> str:
    if breached:
        return 'Weak'

    if bits >= 80:
        return 'Exceptional'
    elif bits >= 60:
        return 'Strong'
    elif bits >= 40:
        return 'Moderate'
    else:
        return 'Weak'


# ------------------------------------------------------------------------------ TODO 6: advice
def advice(report: Report) -> list[str]:
    """At most four pieces of advice, the most important first:
      1. on the breach list;  2. shorter than POLICY['min_length'];
      3. only for a Weak or Moderate password, one line for each kind of pattern in its parts (common
         words only when they make up half the password or more, and a line for look-alike swaps);
      4. nothing so far: praise for Strong or Exceptional, otherwise a nudge to make it longer.
    Never put the password, or any piece of it, in the advice."""
    
def advice(report: Report) -> list[str]:
    suggestions = []

    # 1. Check breach status
    if report.breached:
        suggestions.append(
            "This password appears in a known breach. Change it immediately."
        )

    # 2. Check minimum length
    if report.length < POLICY['min_length']:
        missing = POLICY['min_length'] - report.length

        if missing == 1:
            suggestions.append("add 1 ")
        else:
            suggestions.append(f"Add {missing} more characters.")

    # 3. Check patterns for Weak or Moderate passwords
    if report.strength in ('Weak', 'Moderate'):
        seen = set()

        for part in report.parts:
            if part.kind == 'word':
                if (part.end - part.start) * 2 >= report.length:
                    if 'word' not in seen:
                        suggestions.append(
                            "Avoid using common words."
                        )
                        seen.add('word')

                if part.detail == 'swapped' and 'swapped' not in seen:
                    suggestions.append(
                        "Avoid replacing letters with look-alike symbols."
                    )
                    seen.add('swapped')

            elif part.kind == 'keyboard' and 'keyboard' not in seen:
                suggestions.append(
                    "Avoid keyboard patterns."
                )
                seen.add('keyboard')

            elif part.kind == 'repeat' and 'repeat' not in seen:
                suggestions.append(
                    "Avoid repeating characters."
                )
                seen.add('repeat')

            elif part.kind == 'year' and 'year' not in seen:
                suggestions.append(
                    "Avoid using years."
                )
                seen.add('year')

            elif part.kind == 'sequence' and 'sequence' not in seen:
                suggestions.append(
                    "Avoid predictable sequences."
                )
                seen.add('sequence')

    # 4. Give general advice if nothing else was added
    if not suggestions:
        if report.strength in ('Strong', 'Exceptional'):
            suggestions.append(
                "Good job! Your password has good estimated strength."
            )
        else:
            suggestions.append(
                "Try making your password longer and less predictable."
            )

    return suggestions[:4]



# ------------------------------------------------------------------------------ putting it together (done)
def time_to_guess(bits: float, rate: float) -> str:
    """How long trying 2**bits guesses takes at rate guesses a second, in plain words."""
    seconds = 2 ** min(bits, 200) / rate
    for size, unit in [(31_557_600 * 1e6, None), (31_557_600, 'year'), (86_400, 'day'), (3_600, 'hour'),
                       (60, 'minute'), (1, 'second')]:
        if seconds >= size:
            if unit is None:
                return 'over a million years'
            count = round(seconds / size)
            return f'{count:,} {unit}{"s" if count != 1 else ""}'
    return 'instantly'


def analyse(password: str, username: str = '') -> Report:
    breached = password in BREACHED
    bits, parts = cheapest_cover(password, all_matches(password))
    naive = charset_bits(password)
    bits = min(bits, naive)
    report = Report(len(password), naive, bits, classify(bits, breached), breached,
                    check_policy(password, username), parts)
    report.advice = advice(report)
    return report
