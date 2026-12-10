# Password Coach

A command-line tool that rates a password the way an attacker would try to guess it, and says how to make it stronger. It never shows, saves or sends a password.

**Built for:** Workora Cyber Security, Task 1 – Password Strength Checker

## Screenshots

### Batch analysis of 21 practice passwords

![Password Coach Results](screenshot.png)

### Automated test results

![Automated Checks](screenshot-checks.png)

## What it does

- Checks password policy requirements: minimum length, uppercase, lowercase, digits, special characters and username exclusion.
- Estimates password strength using entropy calculations.
- Shows a simple character-set estimate alongside a pattern-based estimate.
- Detects common words, look-alike substitutions, sequences, repeated patterns, keyboard rows, years and breached passwords.
- Estimates the effort required to guess a password using offline and online attack assumptions.
- Classifies passwords as Weak, Moderate, Strong or Exceptional.
- Provides actionable suggestions without repeating the password.
- Supports batch analysis using CSV files and generates reports without storing passwords.

## How strength is estimated

## How strength is estimated

Password strength is estimated in bits of entropy. The checker compares a simple character-set estimate with a pattern-based estimate that considers common words, breached passwords, sequences, repetitions, keyboard patterns and predictable substitutions.

It uses the estimated guessing difficulty to classify passwords as Weak, Moderate, Strong or Exceptional. Policy compliance is checked separately.

*These are educational estimates, not guarantees of real-world security.*




## Run it

**Requirements:** Python 3.10 or newer.

1. Clone or download this repository.
2. Open the project folder in a terminal.
3. Run the interactive password checker:

```bash
python coach.py
```

Password input is hidden while typing.

To analyse the practice password file:

```bash
python coach.py --file data/practice-passwords.csv
```

To generate a report:

```bash
python coach.py --file data/practice-passwords.csv --report results.csv
```

To run automated checks:

```bash
python check.py
```

## How I tested it

- Ran the automated test script: all 15 checks passed.
- Tested hidden password input and empty input handling.
- Tested username detection and password policy validation.
- Compared common words and look-alike substitutions.
- Tested how adding a random character changes the estimated entropy.
- Tested how changing the minimum-length policy affects validation.
- Analysed 21 synthetic practice passwords across all four strength categories.
- Checked that generated reports do not contain password values.

## Use it responsibly

Test only with your own passwords or synthetic practice data. Never enter real passwords into demonstrations or screenshots.

The tool does not print, save or send the password itself. The included practice lists are for educational testing.

This project is an educational password-strength estimation tool, not a replacement for established password security systems.

## What this project taught me

This project helped me understand why password strength depends on predictable patterns rather than just length or character variety. I learned to break a problem into smaller Python functions, implement pattern-based analysis, and use automated tests to identify and fix errors.

I also learned the importance of protecting sensitive input and ensuring that reports do not expose passwords.