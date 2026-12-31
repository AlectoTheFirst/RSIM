//! Query identifiers shared with clients that verify the returned reference.

pub use rsim_contract::qid::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_round_trips_through_base64() {
        for t in ["", "a", "ab", "abc", "abcd", "{\"source.ip\":\"10.0.0.1\"}"] {
            assert_eq!(decode(&encode(t.as_bytes())).unwrap(), t.as_bytes(), "{t}");
        }
        assert_eq!(encode(b"Man"), "TWFu");
        assert_eq!(encode(b"\xfb\xff"), "-_8");
        assert!(decode("a").is_none());
        assert!(decode("a*bc").is_none());
    }

    #[test]
    fn a_long_text_gets_a_stable_hash() {
        let long = "x".repeat(MAX_INLINE + 1);
        assert!(of(&long).starts_with('h'));
        assert_eq!(of(&long), of(&long));
        assert_eq!(hash(""), "6c62272e07bb014262b821756295c58d");
        assert!(of("{}").starts_with('q'));
    }
}
