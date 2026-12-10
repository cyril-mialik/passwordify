//! Password validation library.
//!
//! Default rules:
//! - no whitespace characters (including inner ones);
//! - length 8..=100;
//! - Latin letters 6..=94;
//! - digits 1..=3;
//! - special characters 1..=3 from the set
//!   `['#', '$', '_', '-', '%', '!', '*', '=', '+', '@']`.
//!
//! # Example
//!
//! ```
//! use passwordify::PasswordValidator;
//!
//! let validator = PasswordValidator::builder().build().unwrap();
//! assert!(validator.validate("  MyP.ss123  ").is_err()); // '.' is not in the default set
//! assert!(validator.validate("  MyPass#123  ").is_ok());
//! ```

use std::collections::HashSet;
use std::fmt;

/// Default set of allowed special characters.
pub const DEFAULT_SPECIAL_CHARS: [char; 10] = ['#', '$', '_', '-', '%', '!', '*', '=', '+', '@'];

#[inline]
fn is_latin_letter(c: char) -> bool {
    c.is_ascii_alphabetic()
}

#[inline]
fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// Validation rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    /// Minimum password length (default 8).
    pub min_length: usize,

    /// Maximum password length (default 100).
    pub max_length: usize,

    /// Minimum number of Latin letters (default 6).
    pub min_letters: usize,

    /// Maximum number of Latin letters (default 94).
    pub max_letters: usize,

    /// Minimum number of digits (default 1).
    pub min_digits: usize,

    /// Maximum number of digits (default 3).
    pub max_digits: usize,

    /// Minimum number of special characters (default 1).
    pub min_special: usize,

    /// Maximum number of special characters (default 3).
    pub max_special: usize,

    /// Set of allowed special characters.
    pub special_chars: HashSet<char>,
}

impl Rules {
    /// Check whether length max and min is appropriate or not.
    pub fn check_length_rule(&self) -> bool {
        self.min_length <= self.max_length
    }

    /// Check whether min length is appropriate for a value or not.
    pub fn check_min_length_rule(&self, value: usize) -> bool {
        self.min_length <= value
    }

    /// Check whether max length is appropriate for a value or not.
    pub fn check_max_length_rule(&self, value: usize) -> bool {
        self.max_length >= value
    }

    /// Check whether letters max and min length is appropriate or not.
    pub fn check_letters_length_rule(&self) -> bool {
        self.min_letters <= self.max_letters
    }

    /// Check whether letter min length is appropriate for a value or not.
    pub fn check_min_letters_length_rule(&self, value: usize) -> bool {
        self.min_letters <= value
    }

    /// Check whether letter max length is appropriate for a value or not.
    pub fn check_max_letters_length_rule(&self, value: usize) -> bool {
        self.max_letters >= value
    }

    /// Check whether digits max and min length is appropriate or not.
    pub fn check_digits_length_rule(&self) -> bool {
        self.min_digits <= self.max_digits
    }

    /// Check whether digits min length is appropriate for a value or not.
    pub fn check_min_digits_length_rule(&self, value: usize) -> bool {
        self.min_digits <= value
    }

    /// Check whether digits max length is appropriate for a value or not.
    pub fn check_max_digits_length_rule(&self, value: usize) -> bool {
        self.max_digits >= value
    }

    /// Check whether special chars max and min length is appropriate or not.
    pub fn check_special_length_rule(&self) -> bool {
        self.min_special <= self.max_special
    }

    /// Check whether special min length is appropriate for a value or not.
    pub fn check_min_special_length_rule(&self, value: usize) -> bool {
        self.min_special <= value
    }

    /// Check whether special max length is appropriate for a value or not.
    pub fn check_max_special_length_rule(&self, value: usize) -> bool {
        self.max_special >= value
    }

    /// Returns `true` if the special-character configuration is valid:
    /// either no special characters are required, or at least one is allowed.
    pub fn check_empty_special_chars_with_min(&self) -> bool {
        !(self.min_special > 0 && self.special_chars.is_empty())
    }

    /// Returns `true` if the special-character configuration is valid:
    /// the minimum does not exceed the number of allowed special characters.
    pub fn check_special_min_exceeds_set(&self) -> bool {
        self.min_special <= self.special_chars.len()
    }

    /// Check if a char is the special char
    pub fn is_special_char(&self, c: char) -> bool {
        self.special_chars.contains(&c)
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            min_length: 8,
            max_length: 100,
            min_letters: 6,
            max_letters: 94,
            min_digits: 1,
            max_digits: 3,
            min_special: 1,
            max_special: 3,
            special_chars: DEFAULT_SPECIAL_CHARS.iter().copied().collect(),
        }
    }
}

/// Errors produced during password validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// The password is empty after trimming whitespace.
    EmptyPassword,

    /// The password contains whitespace characters (inner ones).
    ContainsWhitespace,

    /// The password contains a character that is neither a Latin letter,
    /// nor a digit, nor an allowed special character.
    ForbiddenCharacter(char),

    /// The password is shorter than the minimum length.
    TooShort { min: usize, actual: usize },

    /// The password is longer than the maximum length.
    TooLong { max: usize, actual: usize },

    /// Too few Latin letters.
    TooFewLetters { min: usize, actual: usize },

    /// Too many Latin letters.
    TooManyLetters { max: usize, actual: usize },

    /// Too few digits.
    TooFewDigits { min: usize, actual: usize },

    /// Too many digits.
    TooManyDigits { max: usize, actual: usize },

    /// Too few special characters.
    TooFewSpecialChars { min: usize, actual: usize },

    /// Too many special characters.
    TooManySpecialChars { max: usize, actual: usize },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationError::EmptyPassword => write!(f, "Password is empty"),
            ValidationError::ContainsWhitespace => {
                write!(f, "Password contains whitespace characters")
            }
            ValidationError::ForbiddenCharacter(c) => {
                write!(f, "Password contains a forbidden character: {:?}", c)
            }
            ValidationError::TooShort { min, actual } => {
                write!(
                    f,
                    "Password is too short: minimum {}, current length {}",
                    min, actual
                )
            }
            ValidationError::TooLong { max, actual } => {
                write!(
                    f,
                    "Password is too long: maximum {}, current length {}",
                    max, actual
                )
            }
            ValidationError::TooFewLetters { min, actual } => {
                write!(
                    f,
                    "Too few Latin letters: minimum {}, found {}",
                    min, actual
                )
            }
            ValidationError::TooManyLetters { max, actual } => {
                write!(
                    f,
                    "Too many Latin letters: maximum {}, found {}",
                    max, actual
                )
            }
            ValidationError::TooFewDigits { min, actual } => {
                write!(f, "Too few digits: minimum {}, found {}", min, actual)
            }
            ValidationError::TooManyDigits { max, actual } => {
                write!(f, "Too many digits: maximum {}, found {}", max, actual)
            }
            ValidationError::TooFewSpecialChars { min, actual } => {
                write!(
                    f,
                    "Too few special characters: minimum {}, found {}",
                    min, actual
                )
            }
            ValidationError::TooManySpecialChars { max, actual } => {
                write!(
                    f,
                    "Too many special characters: maximum {}, found {}",
                    max, actual
                )
            }
        }
    }
}

impl std::error::Error for ValidationError {}

/// Builder configuration errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuilderError {
    /// Minimum is greater than maximum for one of the ranges.
    RangeInvalid {
        field: &'static str,
        min: usize,
        max: usize,
    },

    /// The special character set is empty, but the minimum is > 0.
    EmptySpecialCharsWithRequirement,

    /// The special character set contains a non-ASCII character.
    NonAsciiSpecialChar(char),

    /// The special character set contains a letter or a digit.
    SpecialCharIsAlphanumeric(char),

    /// The minimum for special characters exceeds the set size.
    SpecialMinExceedsSet { min: usize, set: usize },
}

impl fmt::Display for BuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuilderError::RangeInvalid { field, min, max } => {
                write!(f, "invalid range for {}: min={} > max={}", field, min, max)
            }
            BuilderError::EmptySpecialCharsWithRequirement => {
                write!(
                    f,
                    "special character set is empty, but the minimum for them is > 0"
                )
            }
            BuilderError::NonAsciiSpecialChar(c) => {
                write!(f, "special character is not ASCII: {:?}", c)
            }
            BuilderError::SpecialCharIsAlphanumeric(c) => {
                write!(f, "special character cannot be a letter/digit: {:?}", c)
            }
            BuilderError::SpecialMinExceedsSet { min, set } => write!(
                f,
                "minimum for special characters ({}) exceeds the set size ({})",
                min, set
            ),
        }
    }
}

impl std::error::Error for BuilderError {}

/// A ready-to-use password validator.
#[derive(Debug, Clone)]
pub struct PasswordValidator {
    rules: Rules,
}

impl PasswordValidator {
    /// Creates a new builder.
    pub fn builder() -> PasswordValidatorBuilder {
        PasswordValidatorBuilder::default()
    }

    /// Returns the current rules.
    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// Validates a password. The password is trimmed of leading and
    /// trailing whitespace first. Returns the normalized password on success.
    pub fn validate(&self, password: &str) -> Result<String, ValidationError> {
        let trimmed = self.normalize(password)?;

        self.check_characters(trimmed)?;
        self.check_length(trimmed)?;
        self.check_counts(trimmed)?;

        Ok(trimmed.to_owned())
    }

    /// Trims the password and rejects empty input or inner whitespace.
    fn normalize<'a>(&self, password: &'a str) -> Result<&'a str, ValidationError> {
        let trimmed = password.trim();

        if trimmed.is_empty() {
            return Err(ValidationError::EmptyPassword);
        }

        if trimmed.chars().any(|c| c.is_whitespace()) {
            return Err(ValidationError::ContainsWhitespace);
        }

        Ok(trimmed)
    }

    /// Rejects any character that is not a Latin letter, a digit,
    /// or an allowed special character.
    fn check_characters(&self, password: &str) -> Result<(), ValidationError> {
        if let Some(c) = password
            .chars()
            .find(|c| !is_latin_letter(*c) && !is_digit(*c) && !self.rules.is_special_char(*c))
        {
            return Err(ValidationError::ForbiddenCharacter(c));
        }

        Ok(())
    }

    /// Checks the total password length against the configured range.
    fn check_length(&self, password: &str) -> Result<(), ValidationError> {
        let len = password.chars().count();

        if !self.rules.check_min_length_rule(len) {
            return Err(ValidationError::TooShort {
                min: self.rules.min_length,
                actual: len,
            });
        }

        if !self.rules.check_max_length_rule(len) {
            return Err(ValidationError::TooLong {
                max: self.rules.max_length,
                actual: len,
            });
        }

        Ok(())
    }

    /// Counts letters, digits and special characters and checks each
    /// count against the configured range.
    fn check_counts(&self, password: &str) -> Result<(), ValidationError> {
        let letters_count = password.chars().filter(|c| is_latin_letter(*c)).count();
        let digits_count = password.chars().filter(|c| is_digit(*c)).count();
        let specials_count = password
            .chars()
            .filter(|c| self.rules.special_chars.contains(c))
            .count();

        if !self.rules.check_min_letters_length_rule(letters_count) {
            return Err(ValidationError::TooFewLetters {
                min: self.rules.min_letters,
                actual: letters_count,
            });
        }

        if !self.rules.check_max_letters_length_rule(letters_count) {
            return Err(ValidationError::TooManyLetters {
                max: self.rules.max_letters,
                actual: letters_count,
            });
        }

        if !self.rules.check_min_digits_length_rule(digits_count) {
            return Err(ValidationError::TooFewDigits {
                min: self.rules.min_digits,
                actual: digits_count,
            });
        }

        if !self.rules.check_max_digits_length_rule(digits_count) {
            return Err(ValidationError::TooManyDigits {
                max: self.rules.max_digits,
                actual: digits_count,
            });
        }

        if !self.rules.check_min_special_length_rule(specials_count) {
            return Err(ValidationError::TooFewSpecialChars {
                min: self.rules.min_special,
                actual: specials_count,
            });
        }

        if !self.rules.check_max_special_length_rule(specials_count) {
            return Err(ValidationError::TooManySpecialChars {
                max: self.rules.max_special,
                actual: specials_count,
            });
        }

        Ok(())
    }
}

/// Builder for [`PasswordValidator`].
#[derive(Default, Debug)]
pub struct PasswordValidatorBuilder {
    rules: Rules,
}

impl PasswordValidatorBuilder {
    /// Sets the minimum password length.
    pub fn min_length(mut self, value: usize) -> Self {
        self.rules.min_length = value;
        self
    }

    /// Sets the maximum password length.
    pub fn max_length(mut self, value: usize) -> Self {
        self.rules.max_length = value;
        self
    }

    /// Sets the minimum number of Latin letters.
    pub fn min_letters(mut self, value: usize) -> Self {
        self.rules.min_letters = value;
        self
    }

    /// Sets the maximum number of Latin letters.
    pub fn max_letters(mut self, value: usize) -> Self {
        self.rules.max_letters = value;
        self
    }

    /// Sets the minimum number of digits.
    pub fn min_digits(mut self, value: usize) -> Self {
        self.rules.min_digits = value;
        self
    }

    /// Sets the maximum number of digits.
    pub fn max_digits(mut self, value: usize) -> Self {
        self.rules.max_digits = value;
        self
    }

    /// Sets the minimum number of special characters.
    pub fn min_special_chars(mut self, value: usize) -> Self {
        self.rules.min_special = value;
        self
    }

    /// Sets the maximum number of special characters.
    pub fn max_special_chars(mut self, value: usize) -> Self {
        self.rules.max_special = value;
        self
    }

    /// Merges the given characters into the set of allowed special characters.
    /// Repeated calls extend the set.
    pub fn extend_special_chars(mut self, chars: &[char]) -> Self {
        self.rules.special_chars.extend(chars.iter().copied());
        self
    }

    /// Replaces the entire set of allowed special characters
    /// (unlike [`Self::extend_special_chars`], which merges).
    pub fn replace_special_chars<I: IntoIterator<Item = char>>(mut self, chars: I) -> Self {
        self.rules.special_chars = chars.into_iter().collect();
        self
    }

    /// Builds a [`PasswordValidator`] while validating the configuration.
    pub fn build(self) -> Result<PasswordValidator, BuilderError> {
        self.validate_ranges()?;
        self.validate_special_chars()?;

        Ok(PasswordValidator { rules: self.rules })
    }

    /// Checks that every range is valid (`min <= max`).
    fn validate_ranges(&self) -> Result<(), BuilderError> {
        let rules = &self.rules;

        if !rules.check_length_rule() {
            return Err(BuilderError::RangeInvalid {
                field: "length",
                min: rules.min_length,
                max: rules.max_length,
            });
        }

        if !rules.check_letters_length_rule() {
            return Err(BuilderError::RangeInvalid {
                field: "letters",
                min: rules.min_letters,
                max: rules.max_letters,
            });
        }

        if !rules.check_digits_length_rule() {
            return Err(BuilderError::RangeInvalid {
                field: "digits",
                min: rules.min_digits,
                max: rules.max_digits,
            });
        }

        if !rules.check_special_length_rule() {
            return Err(BuilderError::RangeInvalid {
                field: "special",
                min: rules.min_special,
                max: rules.max_special,
            });
        }

        Ok(())
    }

    /// Checks that the special-character set is consistent with the rules.
    fn validate_special_chars(&self) -> Result<(), BuilderError> {
        let rules = &self.rules;

        if !rules.check_empty_special_chars_with_min() {
            return Err(BuilderError::EmptySpecialCharsWithRequirement);
        }

        if !rules.check_special_min_exceeds_set() {
            return Err(BuilderError::SpecialMinExceedsSet {
                min: rules.min_special,
                set: rules.special_chars.len(),
            });
        }

        if let Some(c) = rules.special_chars.iter().find(|c| !c.is_ascii()) {
            return Err(BuilderError::NonAsciiSpecialChar(*c));
        }

        if let Some(c) = rules
            .special_chars
            .iter()
            .find(|c| is_latin_letter(**c) || is_digit(**c))
        {
            return Err(BuilderError::SpecialCharIsAlphanumeric(*c));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validator() -> PasswordValidator {
        PasswordValidator::builder().build().unwrap()
    }

    #[test]
    fn default_rules_values() {
        let r = Rules::default();
        assert_eq!(r.min_length, 8);
        assert_eq!(r.max_length, 100);
        assert_eq!(r.min_letters, 6);
        assert_eq!(r.max_letters, 94);
        assert_eq!(r.min_digits, 1);
        assert_eq!(r.max_digits, 3);
        assert_eq!(r.min_special, 1);
        assert_eq!(r.max_special, 3);
        for c in DEFAULT_SPECIAL_CHARS {
            assert!(r.special_chars.contains(&c), "missing {c:?}");
        }
        assert_eq!(r.special_chars.len(), DEFAULT_SPECIAL_CHARS.len());
    }

    #[test]
    fn build_with_defaults_ok() {
        // The default set is non-empty and min_special=1, so build() succeeds.
        assert!(PasswordValidator::builder().build().is_ok());
    }

    #[test]
    fn valid_by_defaults() {
        let v = validator();
        assert!(v.validate("  Abcdef1#  ").is_ok());
    }

    #[test]
    fn each_default_special_char_accepted() {
        let v = validator();
        for &s in &DEFAULT_SPECIAL_CHARS {
            let pwd = format!("Abcdef1{}", s);
            assert!(
                v.validate(&pwd).is_ok(),
                "expected {:?} to be valid, got {:?}",
                pwd,
                v.validate(&pwd)
            );
        }
    }

    #[test]
    fn multiple_distinct_specials_counted() {
        let v = validator();
        // "#$_" = 3 specials, all from the default set.
        assert!(v.validate("Abcdef1#$_").is_ok());
    }

    #[test]
    fn repeated_same_special_counted() {
        let v = validator();
        // "###" = 3 occurrences of the same special character.
        assert!(v.validate("Abcdef1###").is_ok());
    }

    #[test]
    fn unsupported_special_rejected() {
        let v = validator();
        // '.' is not part of the default set.
        assert!(matches!(
            v.validate("Abcdef1."),
            Err(ValidationError::ForbiddenCharacter('.'))
        ));
    }

    #[test]
    fn cyrillic_rejected() {
        assert!(matches!(
            validator().validate("Пароль1#"),
            Err(ValidationError::ForbiddenCharacter('П'))
        ));
    }

    #[test]
    fn accented_latin_rejected() {
        assert!(matches!(
            validator().validate("café1#ab"),
            Err(ValidationError::ForbiddenCharacter('é'))
        ));
    }

    #[test]
    fn emoji_rejected() {
        assert!(matches!(
            validator().validate("Abcdef1#😀"),
            Err(ValidationError::ForbiddenCharacter('😀'))
        ));
    }

    #[test]
    fn empty() {
        let v = validator();
        assert_eq!(v.validate("   "), Err(ValidationError::EmptyPassword));
    }

    #[test]
    fn whitespace_inside() {
        let v = validator();
        assert_eq!(
            v.validate("Abc def1#"),
            Err(ValidationError::ContainsWhitespace)
        );
    }

    #[test]
    fn tab_inside_rejected() {
        let v = validator();
        assert_eq!(
            v.validate("Abc\tdef1#"),
            Err(ValidationError::ContainsWhitespace)
        );
    }

    #[test]
    fn nbsp_inside_rejected() {
        let v = validator();
        assert_eq!(
            v.validate("Abc\u{00A0}def1#"),
            Err(ValidationError::ContainsWhitespace)
        );
    }

    #[test]
    fn trims_outer_whitespace() {
        let v = validator();
        assert_eq!(v.validate("\t Abcdef1# \n").unwrap(), "Abcdef1#");
    }

    #[test]
    fn trim_leading_only() {
        let v = validator();
        assert_eq!(v.validate("   Abcdef1#").unwrap(), "Abcdef1#");
    }

    #[test]
    fn trim_trailing_only() {
        let v = validator();
        assert_eq!(v.validate("Abcdef1#   ").unwrap(), "Abcdef1#");
    }

    #[test]
    fn trim_crlf() {
        let v = validator();
        assert_eq!(v.validate("\r\nAbcdef1#\r\n").unwrap(), "Abcdef1#");
    }

    #[test]
    fn too_short() {
        let v = validator();
        assert!(matches!(
            v.validate("Ab1#"),
            Err(ValidationError::TooShort { min: 8, actual: 4 })
        ));
    }

    #[test]
    fn length_min_minus_one_fails() {
        let v = validator();
        assert!(matches!(
            v.validate("Abcdef1"), // len 7
            Err(ValidationError::TooShort { min: 8, actual: 7 })
        ));
    }

    #[test]
    fn length_exactly_min_ok() {
        let v = validator();
        assert!(v.validate("Abcdef1#").is_ok()); // len 8
    }

    #[test]
    fn length_exactly_max_ok() {
        let v = PasswordValidator::builder().max_length(8).build().unwrap();
        assert!(v.validate("Abcdef1#").is_ok()); // len 8
    }

    #[test]
    fn length_max_plus_one_fails() {
        let v = PasswordValidator::builder().max_length(8).build().unwrap();
        assert!(matches!(
            v.validate("Abcdef1#!"), // len 9
            Err(ValidationError::TooLong { max: 8, actual: 9 })
        ));
    }

    #[test]
    fn too_few_letters() {
        let v = validator();
        // len 8, letters 3, digits 3, specials 2 -> only letters rule violated.
        assert!(matches!(
            v.validate("abc123#!"),
            Err(ValidationError::TooFewLetters { min: 6, actual: 3 })
        ));
    }

    #[test]
    fn letters_exactly_min_ok() {
        let v = validator();
        assert!(v.validate("Abcdef1#").is_ok()); // letters 6
    }

    #[test]
    fn letters_exactly_max_ok() {
        let v = PasswordValidator::builder().max_letters(6).build().unwrap();
        assert!(v.validate("Abcdef1#").is_ok()); // letters 6
    }

    #[test]
    fn too_many_letters() {
        let v = PasswordValidator::builder()
            .min_letters(1)
            .max_letters(4)
            .build()
            .unwrap();

        // letters 6 > 4, everything else fine.
        assert!(matches!(
            v.validate("Abcdef1#"),
            Err(ValidationError::TooManyLetters { max: 4, actual: 6 })
        ));
    }

    #[test]
    fn too_few_digits() {
        let v = validator();
        assert!(matches!(
            v.validate("Abcdefg#"),
            Err(ValidationError::TooFewDigits { min: 1, actual: 0 })
        ));
    }

    #[test]
    fn digits_exactly_min_ok() {
        let v = validator();
        assert!(v.validate("Abcdef1#").is_ok()); // digits 1
    }

    #[test]
    fn digits_exactly_max_ok() {
        let v = validator();
        assert!(v.validate("Abcdef123#").is_ok()); // digits 3
    }

    #[test]
    fn too_many_digits() {
        let v = validator();
        assert!(matches!(
            v.validate("Abcdef1234#"),
            Err(ValidationError::TooManyDigits { max: 3, actual: 4 })
        ));
    }

    #[test]
    fn too_few_special() {
        let v = validator();
        assert!(matches!(
            v.validate("Abcdefg1"),
            Err(ValidationError::TooFewSpecialChars { min: 1, actual: 0 })
        ));
    }

    #[test]
    fn specials_exactly_min_ok() {
        let v = validator();
        assert!(v.validate("Abcdef1#").is_ok()); // specials 1
    }

    #[test]
    fn specials_exactly_max_ok() {
        let v = validator();
        assert!(v.validate("Abcdef1#$_").is_ok()); // specials 3
    }

    #[test]
    fn too_many_special() {
        let v = validator();
        assert!(matches!(
            v.validate("Abcdef1#$_+"),
            Err(ValidationError::TooManySpecialChars { max: 3, actual: 4 })
        ));
    }

    #[test]
    fn error_precedence_empty_first() {
        assert_eq!(
            validator().validate("  "),
            Err(ValidationError::EmptyPassword)
        );
    }

    #[test]
    fn error_precedence_whitespace_before_length() {
        // Both inner whitespace and too short -> ContainsWhitespace.
        assert_eq!(
            validator().validate("A b"),
            Err(ValidationError::ContainsWhitespace)
        );
    }

    #[test]
    fn error_precedence_forbidden_before_length() {
        // Both forbidden char and too short -> ForbiddenCharacter.
        assert!(matches!(
            validator().validate("A.1"),
            Err(ValidationError::ForbiddenCharacter('.'))
        ));
    }

    #[test]
    fn error_precedence_length_before_counts() {
        // Short and too few letters -> TooShort.
        assert!(matches!(
            validator().validate("a1#"),
            Err(ValidationError::TooShort { .. })
        ));
    }

    #[test]
    fn custom_special_chars_are_merged_with_default() {
        let v = PasswordValidator::builder()
            .extend_special_chars(&['@'])
            .build()
            .unwrap();
        assert!(v.validate("Abcdef1@").is_ok());
        assert!(v.validate("Abcdef1#").is_ok());
    }

    #[test]
    fn replace_special_chars_overrides_default() {
        let v = PasswordValidator::builder()
            .replace_special_chars(['@'])
            .build()
            .unwrap();
        assert!(v.validate("Abcdef1@").is_ok());
        assert!(matches!(
            v.validate("Abcdef1#"),
            Err(ValidationError::ForbiddenCharacter('#'))
        ));
    }

    #[test]
    fn build_range_invalid_length() {
        let e = PasswordValidator::builder()
            .min_length(10)
            .max_length(5)
            .build()
            .unwrap_err();
        assert!(matches!(
            e,
            BuilderError::RangeInvalid {
                field: "length",
                ..
            }
        ));
    }

    #[test]
    fn build_range_invalid_letters() {
        let e = PasswordValidator::builder()
            .min_letters(10)
            .max_letters(5)
            .build()
            .unwrap_err();
        assert!(matches!(
            e,
            BuilderError::RangeInvalid {
                field: "letters",
                ..
            }
        ));
    }

    #[test]
    fn build_range_invalid_digits() {
        let e = PasswordValidator::builder()
            .min_digits(10)
            .max_digits(5)
            .build()
            .unwrap_err();
        assert!(matches!(
            e,
            BuilderError::RangeInvalid {
                field: "digits",
                ..
            }
        ));
    }

    #[test]
    fn build_range_invalid_special() {
        let e = PasswordValidator::builder()
            .min_special_chars(10)
            .max_special_chars(5)
            .build()
            .unwrap_err();
        assert!(matches!(
            e,
            BuilderError::RangeInvalid {
                field: "special",
                ..
            }
        ));
    }

    #[test]
    fn build_empty_special_with_requirement() {
        let e = PasswordValidator::builder()
            .replace_special_chars(std::iter::empty())
            .min_special_chars(1)
            .build()
            .unwrap_err();
        assert_eq!(e, BuilderError::EmptySpecialCharsWithRequirement);
    }

    #[test]
    fn build_special_min_exceeds_set() {
        let e = PasswordValidator::builder()
            .replace_special_chars(['#'])
            .min_special_chars(3)
            .build()
            .unwrap_err();
        assert_eq!(e, BuilderError::SpecialMinExceedsSet { min: 3, set: 1 });
    }

    #[test]
    fn build_non_ascii_special_rejected() {
        let e = PasswordValidator::builder()
            .extend_special_chars(&['§'])
            .build()
            .unwrap_err();
        assert!(matches!(e, BuilderError::NonAsciiSpecialChar('§')));
    }

    #[test]
    fn build_alphanumeric_special_rejected() {
        let e = PasswordValidator::builder()
            .extend_special_chars(&['a'])
            .build()
            .unwrap_err();
        assert!(matches!(e, BuilderError::SpecialCharIsAlphanumeric('a')));
    }

    #[test]
    fn build_min_equals_max_ok() {
        // With `<=` in check_*_rule, min == max is a valid configuration
        // meaning "exactly this count".
        let v = PasswordValidator::builder()
            .min_length(8)
            .max_length(8)
            .build()
            .unwrap();
        assert!(v.validate("Abcdef1#").is_ok()); // len 8
        assert!(matches!(
            v.validate("Abcdef1"), // len 7
            Err(ValidationError::TooShort { min: 8, actual: 7 })
        ));
        assert!(matches!(
            v.validate("Abcdef1#!"), // len 9
            Err(ValidationError::TooLong { max: 8, actual: 9 })
        ));
    }

    #[test]
    fn display_too_short() {
        let e = ValidationError::TooShort { min: 8, actual: 4 };
        assert_eq!(
            e.to_string(),
            "Password is too short: minimum 8, current length 4"
        );
    }

    #[test]
    fn display_forbidden_char() {
        let e = ValidationError::ForbiddenCharacter('.');
        assert_eq!(
            e.to_string(),
            "Password contains a forbidden character: '.'"
        );
    }

    #[test]
    fn display_builder_range_invalid() {
        let e = BuilderError::RangeInvalid {
            field: "length",
            min: 10,
            max: 5,
        };
        assert_eq!(e.to_string(), "invalid range for length: min=10 > max=5");
    }

    #[test]
    fn error_types_implement_std_error() {
        fn assert_error<E: std::error::Error>() {}
        assert_error::<ValidationError>();
        assert_error::<BuilderError>();
    }

    #[test]
    fn validator_is_clone() {
        let v = validator();
        let v2 = v.clone();
        assert!(v2.validate("Abcdef1#").is_ok());
    }
}
