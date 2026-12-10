# Password Coach

A command-line tool that rates a password the way an attacker would try to guess it, and says how to make it stronger. It never shows, saves or sends a password.

**Built for:** Workora Cyber Security, Task 1 (Password Strength Checker)

![The tool running in a terminal](screenshot.png)

![Automated test results](screenshot-checks.png)

## What it does

- Checks a password policy: length, the four kinds of character, and no username inside.
- Shows the simple character-set estimate next to a realistic one.
- Finds common words (even with @ for a), sequences, repeats, keyboard rows, years and breached passwords.
- Works out the cheapest way to guess the whole password, in bits and in time.
- Rates it Weak, Moderate, Strong or Exceptional, with advice that never repeats the password.
- Rates a whole practice file at once and saves the results without passwords.

## Run it

1. Install Python 3.10 or newer.
2. Rate a password: `python coach.py` (nothing shows as you type).
3. Rate the practice passwords: `python coach.py --file data/practice-passwords.csv --report results.csv`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the automated checks that came with the task. All 15 checks passed.
- Manually tested hidden password input, username detection, look-alike substitutions, empty input, and changes to the minimum-length policy.
- Checked the generated CSV report to confirm that it contains no passwords.

## Use it responsibly

Test only your own passwords and the practice files. The tool never prints, saves or sends a password, and the practice lists in `data/` are made up.

This tool is an educational estimate, not a guarantee of how long a real password would take to crack.

## What this project taught me

This project helped me understand why password strength depends on predictable patterns, not just length or the number of character types. I learned to break a problem into smaller functions, test them individually, and debug errors using automated checks. I also learned the importance of protecting sensitive input and avoiding password storage in reports.