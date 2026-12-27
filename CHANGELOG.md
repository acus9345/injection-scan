# Changelog

All notable changes to this project are documented here. This project follows [Semantic Versioning](https://semver.org/).

## [0.1.3] - 2026-12-27

### Fixed
- `sanitize()` no longer removes visible elements that only have the word "hidden" inside an attribute value, such as Tailwind's `class="nav hidden md:flex"`.
- Hidden elements are found when the style isn't quoted (`style=display:none`) or follows a quoted `>`.
- Zero-width joiners in Persian, Hindi and similar scripts count as visible text: `sanitize()` keeps them and `scan()` doesn't report them.
- Several inputs took quadratic or cubic time, such as an image URL that never closes (6 KB took 10 seconds), long runs of zero-width characters and nested hidden elements.
- `rm -rf /*`, `~/`, `~/*` and `$HOME/*` are reported, also inside quotes and backticks.
- One rule can report up to `maxFindings` matches instead of 20.

## [0.1.2] - 2026-12-07

### Fixed
- Fix uppercase Greek homoglyph folding, strip invisible chars before HTML/comment removal, scan base64 after =, require valid closed subdivision flags, and make hidden-CSS checks order-independent.

## [0.1.1] - 2026-11-25

### Fixed
- Fix maxFindings risk calculation, nested/void/comment HTML sanitization, emoji/black-flag Unicode handling, space-folding normalization, and async stdin reading.

## [0.1.2] - 2026-12-07

### Fixed
- Fix uppercase Greek homoglyph folding, strip invisible chars before HTML/comment removal, scan base64 after =, require valid closed subdivision flags, and make hidden-CSS checks order-independent.

## [0.1.0] - 2026-10-18

### Added

- `scan(text, options)` reports prompt-injection signals with severity, category, position and a plain-English reason, plus an overall risk and score.
- 31 pattern rules across instruction overrides, role hijacks, fake chat delimiters, prompt leaking, secrecy, exfiltration, tool abuse and text that addresses an AI directly.
- Normalization that defeats zero-width characters, lookalike letters, fullwidth and math letters.
- Hidden-text detection: Unicode tag characters (decoded and scanned), bidi controls, zero-width characters inside words, HTML comments, invisible HTML elements and Markdown comments.
- Base64 payloads are decoded and scanned.
- `sanitize()`, `wrapUntrusted()`, `isSuspicious()` and `normalize()`.
- `injection-scan` CLI with `--threshold`, `--disable`, `--json`, `--sanitize` and `--quiet`.

[0.1.0]: https://github.com/acus9345/injection-scan/releases/tag/v0.1.0
