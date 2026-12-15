//! The `THREAD` response (RFC 5256): `* THREAD (2)(3 6 (4 23)(44 7 96))`.
//! Each top-level parenthesized list is one conversation; the nesting inside
//! it says who answered whom, which the tools do not need, so a thread is
//! read as the UIDs it holds.

/// The conversations in one `THREAD` response's data (what follows
/// `THREAD`), each as its UIDs in the order the server gave them.
pub fn parse(data: &str) -> Result<Vec<Vec<u32>>, String> {
    let mut threads: Vec<Vec<u32>> = Vec::new();
    let mut depth = 0usize;
    let mut number: Option<u32> = None;
    let bad = || format!("unreadable THREAD response: {data:.200}");
    for c in data.chars() {
        if let Some(d) = c.to_digit(10) {
            if depth == 0 {
                return Err(bad());
            }
            number = Some(
                number
                    .unwrap_or(0)
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(d))
                    .ok_or_else(bad)?,
            );
            continue;
        }
        if let Some(n) = number.take() {
            threads.last_mut().ok_or_else(bad)?.push(n);
        }
        match c {
            '(' => {
                if depth == 0 {
                    threads.push(Vec::new());
                }
                depth += 1;
            }
            ')' => depth = depth.checked_sub(1).ok_or_else(bad)?,
            ' ' | '\r' | '\n' => {}
            _ => return Err(bad()),
        }
    }
    if depth != 0 || number.is_some() {
        return Err(bad());
    }
    threads.retain(|t| !t.is_empty());
    Ok(threads)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_top_level_list_is_one_conversation() {
        assert_eq!(
            parse(" (2)(3 6 (4 23)(44 7 96))").unwrap(),
            vec![vec![2], vec![3, 6, 4, 23, 44, 7, 96]]
        );
        // A thread whose root is missing starts with a nested list.
        assert_eq!(parse("((3)(5))").unwrap(), vec![vec![3, 5]]);
        assert_eq!(parse("").unwrap(), Vec::<Vec<u32>>::new());
        assert_eq!(parse(" ").unwrap(), Vec::<Vec<u32>>::new());
    }

    #[test]
    fn what_is_not_a_thread_response_is_refused() {
        for bad in ["(1", "1)", "(1))", "3", "(a)", "(99999999999)"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
