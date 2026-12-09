# passwordify

A lightweight, dependency-free password validation library for Rust.

`passwordify` validates passwords against a configurable set of rules using a
builder pattern. It supports length limits, character-class counts (Latin
letters, digits, special characters), whitespace rejection, and a custom set of
allowed special characters. The password is trimmed of leading/trailing
whitespace before validation, and the normalized password is returned on
success.

## Features

- **No dependencies** — uses only the Rust standard library.
- **Builder pattern** — configure rules fluently and validate at `build()` time.
- **Sensible defaults** — works out of the box, but every rule is configurable.
- **Latin-only letters** — only `a-z` / `A-Z` are accepted as letters.
- **Whitespace-free** — inner whitespace (spaces, tabs, newlines, NBSP, …) is rejected; outer whitespace is trimmed.
- **Explicit errors** — every rule has a dedicated `ValidationError` variant.
- **Config validation** — invalid builder configurations are reported as `BuilderError`, not silently accepted.

## Default rules

| Rule              | Min | Max | Notes                                      |
|-------------------|-----|-----|--------------------------------------------|
| Length            | 8   | 100 | Total number of `char`s                    |
| Latin letters     | 6   | 94  | `a-z`, `A-Z` only                          |
| Digits            | 1   | 3   | `0-9`                                      |
| Special characters| 1   | 3   | From the allowed set                       |

Default special character set:

```text
['#', '$', '_', '-', '%', '!', '*', '=', '+', '@']
```

## Installation

Add the crate to your `Cargo.toml`:

```toml
[dependencies]
passwordify = "0.1.0"
```

Or, if you're using it from a local path:

```toml
[dependencies]
passwordify = { path = "../passwordify" }
```

## Usage

### Basic usage with defaults

```rust
use passwordify::PasswordValidator;

let validator = PasswordValidator::builder().build().unwrap();

// Valid: 10 chars, 6 letters, 3 digits, 1 special char ('#').
assert!(validator.validate("  MyPass#123  ").is_ok());

// Invalid: '.' is not in the default special character set.
assert!(validator.validate("  MyP.ss123  ").is_err());
```

`validate` returns `Result<String, ValidationError>`. On success, the returned
string is the trimmed password, ready to be hashed.

### Custom rules

```rust
use passwordify::PasswordValidator;

let validator = PasswordValidator::builder()
    .min_length(12)
    .max_length(64)
    .min_letters(8)
    .max_letters(40)
    .min_digits(2)
    .max_digits(6)
    .min_special_chars(2)
    .max_special_chars(4)
    .extend_special_chars(&['?', '~']) // added to the default set
    .build()
    .unwrap();

assert!(validator.validate("LongerPass123!?").is_ok());
```

### Replacing the special character set

`extend_special_chars` __merges__ into the default set. If you want to allow
__only__ your own special characters, use `replace_special_chars`:

```Rust
use passwordify::PasswordValidator;

let validator = PasswordValidator::builder()
    .replace_special_chars(['@', '.'])
    .build()
    .unwrap();

assert!(validator.validate("Abcdef1@").is_ok());
assert!(validator.validate("Abcdef1.").is_ok());
assert!(validator.validate("Abcdef1#").is_err()); // '#' no longer allowed
```

### Inspecting the rules

```rust
use passwordify::PasswordValidator;

let validator = PasswordValidator::builder().build().unwrap();
let rules = validator.rules();

assert_eq!(rules.min_length, 8);
assert_eq!(rules.max_length, 100);
assert_eq!(rules.min_letters, 6);
assert_eq!(rules.max_letters, 94);
assert_eq!(rules.min_digits, 1);
assert_eq!(rules.max_digits, 3);
assert_eq!(rules.min_special, 1);
assert_eq!(rules.max_special, 3);
```

### Validation order

Rules are checked in a fixed order. The __first__ violated rule determines the
returned `ValidationError`:

- __Empty__ after trim - `EmptyPassword`;
- __Inner whitespace__ - `ContainsWhitespace`;
- __Forbidden character__ (not _latin_, not _digit_, not _allowed special_) - `ForbiddenCharacter`;
- __Length__ - `TooShort` / `TooLong`;
- __Latin letters__ - `TooFewLetters` / `TooManyLetters`;
- __Digits__ - `TooFewDigits` / `TooManyDigits`;
- __Special characters__ - `TooFewSpecialChars` / `TooManySpecialChars`;

This order is intentional: a forbidden character is reported before any
counting, so you never get a confusing "too few digits" for a password that
contains a character that isn't allowed at all.

## Errors

### `ValidationError`

| Variant | Fileds | Meaning |
|-----------|----------|-------------|
| `EmptyPassword` | 	—	| New story trim |
| `ContainsWhitespace` | 	— | Whitespace inside |
| `ForbiddenCharacter` | 	`char` | Character is not _latin_ / _digit_ / _allowed_ special |
| `TooShort` | `min`, `actual` | Length below minimum |
| `TooLong` | 	`max`, `actual` | Length above maximum |
| `TooFewLetters` | 	`min`, `actual` | Too few Latin letters |
| `TooManyLetters` | 	`max`, `actual` | Too many Latin letters |
| `TooFewDigits` | 	`min`, `actual` | Too few digits |
| `TooManyDigits` | 	`max`, `actual` | Too many digits |
| `TooFewSpecialChars` | 	`min`, `actual` | Too few special characters |
| `TooManySpecialChars` | 	`max`, `actual` | Too many special characters |

### `BuilderError`

| Variant | Fileds | Meaning |
|-----------|----------|-------------|
| `RangeInvalid` | 	`field`, `min`, `max` | `min` > `max` for one of the ranges |
| `EmptySpecialCharsWithRequirement` | 	— | Special set empty but `min_special > 0` |
| `NonAsciiSpecialChar` | 	`char` | Special set contains a non-ASCII char |
| `SpecialCharIsAlphanumeric` | 	`char` | Special set contains a _letter_ / _digit_ |
| `SpecialMinExceedsSet` | 	`min`, `set` | `min_special` exceeds the set size |

Both error types implement `std::error::Error` and `Display`, so they work
with `?`, `Box<dyn Error>`, and `anyhow`-style error handling.

## Notes on behavior

- __Trimming__: validate calls `str::trim()` before anything else. The
returned password is the trimmed version.
- __Inner whitespace__: any `char::is_whitespace()` inside the password —
including `\t`, `\n`, `\r`, and NBSP (`\u{00A0}`) — is rejected.
- __Length__ is measured in `chars`, not bytes. Since only ASCII is allowed, this is equivalent for valid passwords, but it's the semantically correct choice.
- `min == max` is allowed and means "exactly this count" (e.g. `min_length(8).max_length(8)` accepts passwords of exactly 8 characters).
- __Special character set__ must contain only ASCII, non-alphanumeric characters. Letters and digits are always allowed as their own categories and should not appear in the special set.

## Testing

The crate ships with a comprehensive test suite covering defaults, boundaries, builder errors, whitespace handling, Unicode rejection, error precedence, and `Display` formatting:

```rust
cargo test
```

Run clippy to check for lints:

```rust
cargo clippy -- -D warnings
```
