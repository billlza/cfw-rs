//! Shared expression matching for log, rule and connection lists. Do not
//! run a backtracking engine on controller-provided strings in the UI.
use regex::{Regex, RegexBuilder};
use std::{ptr, slice, str};

const MAX_PATTERN_BYTES: usize = 1024;
const COMPILED_LIMIT: usize = 1024 * 1024;

/// # Safety
/// The caller lends a readable UTF-8 buffer for the duration of this call.
/// Null means to perform a case-insensitive literal search, as for a partial
/// expression still being edited. The caller owns each non-null result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfw_search_compile(pattern: *const u8, length: usize) -> *mut Regex {
    if pattern.is_null() || !(1..=MAX_PATTERN_BYTES).contains(&length) {
        return ptr::null_mut();
    }
    // SAFETY: a non-null, size-bounded slice was lent by the caller.
    let Ok(expression) = str::from_utf8(unsafe { slice::from_raw_parts(pattern, length) }) else {
        return ptr::null_mut();
    };
    match RegexBuilder::new(expression)
        .case_insensitive(true)
        .size_limit(COMPILED_LIMIT)
        .dfa_size_limit(COMPILED_LIMIT)
        .build()
    {
        Ok(compiled) => Box::into_raw(Box::new(compiled)),
        Err(_) => ptr::null_mut(),
    }
}

/// # Safety
/// The search must still be owned by its native view. If nonempty, line
/// must point to length readable bytes. Neither buffer escapes this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfw_search_matches(
    search: *const Regex,
    line: *const u8,
    length: usize,
) -> bool {
    if search.is_null() || length > isize::MAX as usize {
        return false;
    }
    let bytes = if length == 0 {
        &[]
    } else if line.is_null() {
        return false;
    } else {
        // SAFETY: nonempty slice supplied by the native wrapper.
        unsafe { slice::from_raw_parts(line, length) }
    };
    // SAFETY: a live search handle is borrowed for this call.
    str::from_utf8(bytes).is_ok_and(|s| unsafe { &*search }.is_match(s))
}

/// # Safety
/// The handle must be null or one unreleased result of cfw_search_compile
/// with no active matches. The caller transfers ownership back to Rust.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfw_search_free(search: *mut Regex) {
    if !search.is_null() {
        // SAFETY: take back the Box allocated by cfw_search_compile once.
        drop(unsafe { Box::from_raw(search) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_search_borrows_unicode_and_reuses_the_handle() {
        let expression = r"^(london|伦敦)\s+\d+$";
        // SAFETY: all slices are live and the handle has a single owner.
        unsafe {
            let search = cfw_search_compile(expression.as_ptr(), expression.len());
            assert!(!search.is_null());
            for (input, matched) in [("LONDON 01", true), ("伦敦 2", true), ("London", false)] {
                assert_eq!(
                    cfw_search_matches(search, input.as_ptr(), input.len()),
                    matched
                );
            }
            assert!(!cfw_search_matches(search, ptr::null(), 0));
            cfw_search_free(search);
        }
    }

    #[test]
    fn literal_search_is_required_for_partial_or_over_budget_expressions() {
        // SAFETY: all slices are live and the null release is defined.
        unsafe {
            for pattern in ["", "[", r"(x)\1", &"a".repeat(MAX_PATTERN_BYTES + 1)] {
                assert!(cfw_search_compile(pattern.as_ptr(), pattern.len()).is_null());
            }
            cfw_search_free(ptr::null_mut());
        }
    }
}
