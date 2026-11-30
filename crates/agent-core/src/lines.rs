// Project:   hyperi-agent
// File:      crates/agent-core/src/lines.rs
// Purpose:   Reads newline-ended lines with a cap on each line's length
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads newline-ended lines with a cap on each line's length, for sources that read a child
//! process's output or a file another program writes.

use std::io::{self, BufRead};

/// What one read of a line found.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A whole line is in the buffer.
    Complete,
    /// The line was over the cap: it was read and thrown away.
    TooLong,
    /// The input ended. A last line with no newline leaves its bytes in `out`, which are not a
    /// whole line.
    End,
}

/// Reads one line into `out`, keeping at most `cap` bytes of it. A longer line is read to its
/// newline and discarded, so memory stays bounded and the next line starts clean.
///
/// # Errors
///
/// Returns the reader's error, other than an interrupted read, which is retried.
pub fn read_capped_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    cap: usize,
) -> io::Result<Line> {
    out.clear();
    let mut too_long = false;
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buffer.is_empty() {
            return Ok(Line::End);
        }
        let newline = memchr::memchr(b'\n', buffer);
        let chunk = &buffer[..newline.unwrap_or(buffer.len())];
        if !too_long {
            if out.len() + chunk.len() > cap {
                too_long = true;
                out.clear();
            } else {
                out.extend_from_slice(chunk);
            }
        }
        let used = chunk.len() + usize::from(newline.is_some());
        reader.consume(used);
        if newline.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Complete
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn a_line_over_the_cap_is_discarded_whole_and_the_next_is_read_clean() {
        let mut input = Cursor::new(b"short\nthis one is far too long\nafter\ncut off".to_vec());
        let mut out = Vec::new();
        let mut read = |cap| read_capped_line(&mut input, &mut out, cap).unwrap();
        assert_eq!(read(10), Line::Complete);
        assert_eq!(read(10), Line::TooLong);
        assert_eq!(read(10), Line::Complete);
        assert_eq!(
            read(10),
            Line::End,
            "a last line with no newline is cut off"
        );
    }

    #[test]
    fn a_line_exactly_at_the_cap_is_kept_and_one_past_it_is_not() {
        let mut out = Vec::new();
        let mut at_cap = Cursor::new(b"12345\n".to_vec());
        assert_eq!(
            read_capped_line(&mut at_cap, &mut out, 5).unwrap(),
            Line::Complete
        );
        assert_eq!(out, b"12345");
        let mut past_cap = Cursor::new(b"123456\n".to_vec());
        assert_eq!(
            read_capped_line(&mut past_cap, &mut out, 5).unwrap(),
            Line::TooLong
        );
    }
}
