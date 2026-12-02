//! Validation, precedence, and suggestions for stored preset versions.

use anyhow::{Result, bail};

pub(crate) fn suggest_next_patch_version(version: &str) -> String {
    if validate_semver(version).is_err() {
        return "1.0.0".to_owned();
    }
    let (core, _) = semantic_parts(version);
    let mut parts: Vec<String> = core.split('.').map(str::to_owned).collect();
    for index in (0..3).rev() {
        let mut digits = parts[index].as_bytes().to_vec();
        let mut carry = true;
        for digit in digits.iter_mut().rev() {
            if *digit < b'9' {
                *digit += 1;
                carry = false;
                break;
            }
            *digit = b'0';
        }
        if carry {
            digits.insert(0, b'1');
        }
        // Validated ASCII decimal digits remain valid UTF-8 after increment.
        parts[index] = digits.into_iter().map(char::from).collect();
        let candidate = parts.join(".");
        if candidate.len() <= 64 {
            return candidate;
        }
        parts[index] = "0".to_owned();
    }
    String::new()
}

pub(super) fn validate_newer_version(current: &str, candidate: &str) -> Result<()> {
    validate_semver(current)?;
    validate_semver(candidate)?;
    if compare_versions(candidate, current).is_le() {
        bail!("new preset version must be newer than {current}");
    }
    Ok(())
}

fn semantic_parts(version: &str) -> (&str, Option<&str>) {
    let (without_build, _) = split_once_optional(version, '+');
    split_once_optional(without_build, '-')
}

/// Semantic precedence without narrowing previously accepted numeric fields
/// to u64. Callers supply versions already accepted by validate_semver.
pub(super) fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (left_core, left_pre) = semantic_parts(left);
    let (right_core, right_pre) = semantic_parts(right);
    let numeric =
        |left: &str, right: &str| left.len().cmp(&right.len()).then_with(|| left.cmp(right));
    for (left, right) in left_core.split('.').zip(right_core.split('.')) {
        let order = numeric(left, right);
        if !order.is_eq() {
            return order;
        }
    }
    match (left_pre, right_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => {
            let mut left = left.split('.');
            let mut right = right.split('.');
            loop {
                let order = match (left.next(), right.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(left), Some(right)) => match (
                        left.bytes().all(|byte| byte.is_ascii_digit()),
                        right.bytes().all(|byte| byte.is_ascii_digit()),
                    ) {
                        (true, true) => numeric(left, right),
                        (true, false) => Ordering::Less,
                        (false, true) => Ordering::Greater,
                        (false, false) => left.cmp(right),
                    },
                };
                if !order.is_eq() {
                    return order;
                }
            }
        }
    }
}

pub(super) fn validate_semver(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 64 || !value.is_ascii() {
        bail!("preset version must be an ASCII semantic version");
    }
    let (without_build, build) = split_once_optional(value, '+');
    if let Some(build) = build {
        validate_identifiers(build, false, "build metadata")?;
    }
    let (core, prerelease) = split_once_optional(without_build, '-');
    if let Some(prerelease) = prerelease {
        validate_identifiers(prerelease, true, "prerelease")?;
    }
    let components: Vec<_> = core.split('.').collect();
    if components.len() != 3
        || components
            .iter()
            .any(|component| !valid_numeric_identifier(component))
    {
        bail!("preset version must use major.minor.patch semantic versioning");
    }
    Ok(())
}

fn split_once_optional(value: &str, separator: char) -> (&str, Option<&str>) {
    value
        .split_once(separator)
        .map_or((value, None), |(left, right)| (left, Some(right)))
}

fn valid_numeric_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn validate_identifiers(value: &str, reject_numeric_leading_zero: bool, field: &str) -> Result<()> {
    if value.is_empty() {
        bail!("semantic-version {field} is empty");
    }
    for identifier in value.split('.') {
        if identifier.is_empty()
            || !identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || (reject_numeric_leading_zero
                && identifier.bytes().all(|byte| byte.is_ascii_digit())
                && !valid_numeric_identifier(identifier))
        {
            bail!("semantic-version {field} contains an invalid identifier");
        }
    }
    Ok(())
}
