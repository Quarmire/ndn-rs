//! The one cleaner of words that a peer chose and that reach a person: a name a holder claims
//! ([`attach::node::peer_label`](crate::attach)), the words of a holder's `CKPT_REFUSED`,
//! `CHAN_END`, `READ_END` and `REFUSED` (`H_TEXT`), and the reason a ring's owner gives for
//! declining an attach ([`RingRefused`](crate::RingRefused)). A hostile peer chooses these
//! octets, and they end in a person's terminal, panel or log, where an escape sequence moves the
//! cursor, sets the title or rewrites the line above, and a bidirectional override reorders the
//! words that say what to do.

/// What a peer's words become before they are put in front of a person: only what a terminal or a
/// panel shows as plain text, on one line.
///
/// Removed: every escape sequence (`ESC [` … final byte, `ESC ]` and the other string commands
/// up to `BEL` or `ST`, two-character escapes and their 8-bit forms), the other control
/// characters, and the invisible format characters (bidirectional overrides, zero-width marks,
/// tag characters). Every run of white space (newlines and tabs included) becomes one space.
/// Of a claim longer than `scan` characters the rest is ignored (a hostile text costs bounded
/// work); a result longer than `max` characters is cut with an ellipsis. Nothing left is the
/// empty string: the caller says what that means.
pub(crate) fn plain(claimed: &str, scan: usize, max: usize) -> String {
    let mut chars = claimed.chars().take(scan).peekable();
    let mut plain = String::new();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => {
                if let Some(kind) = chars.next() {
                    skip_escape(kind, &mut chars);
                }
            }
            // The 8-bit forms: `CSI` is U+009B, the escape `ESC [`.
            '\u{80}'..='\u{9f}' => {
                skip_escape(
                    char::from_u32(u32::from(c) - 0x40).unwrap_or('@'),
                    &mut chars,
                );
            }
            c if c.is_whitespace() => plain.push(' '),
            c if c.is_control() || is_format(c) => {}
            c => plain.push(c),
        }
    }
    let words = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.chars().count() <= max {
        return words;
    }
    let mut cut: String = words.chars().take(max.saturating_sub(1)).collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    cut
}

/// Characters that show as nothing, or that move the text around them.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Skip the rest of the escape sequence whose second character is `kind`.
fn skip_escape(kind: char, chars: &mut std::iter::Peekable<impl Iterator<Item = char>>) {
    match kind {
        // `CSI`: parameters and intermediates, then one final byte.
        '[' => {
            while chars
                .next_if(|c| ('\u{20}'..='\u{3f}').contains(c))
                .is_some()
            {}
            chars.next_if(|c| ('\u{40}'..='\u{7e}').contains(c));
        }
        // `OSC`, `DCS`, `SOS`, `PM`, `APC`: a string up to `BEL` or `ST`, or the end.
        ']' | 'P' | 'X' | '^' | '_' => {
            while let Some(c) = chars.next() {
                match c {
                    '\u{7}' | '\u{9c}' => break,
                    '\u{1b}' => {
                        chars.next_if_eq(&'\\');
                        break;
                    }
                    _ => {}
                }
            }
        }
        // `ESC ( B` and the like: intermediates, then one final. Any other second character
        // is the whole sequence.
        '\u{20}'..='\u{2f}' => {
            while chars
                .next_if(|c| ('\u{20}'..='\u{2f}').contains(c))
                .is_some()
            {}
            chars.next_if(|c| ('\u{30}'..='\u{7e}').contains(c));
        }
        _ => {}
    }
}

/// The words of a peer, as a person is told them: [`plain`] to [`WORDS_MAX`] characters.
/// The words of a peer, as a person is told them: [`plain`] to 1,024 characters (at most 4,096 are
/// looked at). Public so that a host that logs or shows a peer's words (a ring's owner's reason)
/// cleans them with the one function the heap does.
pub fn words(peer_text: &str) -> String {
    plain(peer_text, WORDS_SCAN, WORDS_MAX)
}

/// The most characters of a peer's words that reach a person.
pub(crate) const WORDS_MAX: usize = 1024;

/// The most characters of a peer's words that are looked at.
const WORDS_SCAN: usize = 4096;
