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
        // Independently encoded canonical JSON vectors (base64url and FNV-1a 128).
        assert_eq!(MAX_INLINE, 1024);
        let body = |value: String| serde_json::json!({"source.ip":value}).to_string();
        let short = body("x".repeat(1008));
        assert_eq!(short.len(), 1024);
        assert_eq!(
            of(&short),
            format!("qeyJzb3VyY2UuaXAiOiJ4{}eHgifQ", "eHh4".repeat(335))
        );
        for (c, id) in [
            ("x", "he9c90012ebcd53115a9d3f6fb49216c3"),
            ("y", "ha9d423ee54821eec54bcbf4b7e28b88c"),
        ] {
            let long = body(c.repeat(1009));
            assert_eq!(long.len(), 1025);
            assert_eq!(of(&long), id);
        }
        assert_eq!(hash(""), "6c62272e07bb014262b821756295c58d");
        assert!(of("{}").starts_with('q'));
    }
}
