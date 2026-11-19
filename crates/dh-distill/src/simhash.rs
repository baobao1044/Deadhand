//! SimHash fingerprints used for response similarity and drift detection.

/// 64-bit SimHash over token trigrams. Similar documents produce small
/// Hamming distances; unrelated documents diverge.
pub fn simhash64(text: &str) -> u64 {
    let tokens = tokenize(text);
    if tokens.is_empty() {
        return 0;
    }

    let mut vector = [0_i32; 64];
    let mut shingles: Vec<String> = Vec::with_capacity(tokens.len());
    for window in tokens.windows(3) {
        shingles.push(window.join(" "));
    }
    if shingles.is_empty() {
        shingles = tokens;
    }

    for shingle in shingles {
        let hash = fnv1a64(shingle.as_bytes());
        for (bit, weight) in vector.iter_mut().enumerate() {
            if (hash >> bit) & 1 == 1 {
                *weight += 1;
            } else {
                *weight -= 1;
            }
        }
    }

    let mut fingerprint = 0_u64;
    for (bit, weight) in vector.iter().enumerate() {
        if *weight > 0 {
            fingerprint |= 1_u64 << bit;
        }
    }
    fingerprint
}

pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Normalized distance in [0, 1].
pub fn normalized_distance(a: u64, b: u64) -> f32 {
    hamming_distance(a, b) as f32 / 64.0
}

fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            current.extend(ch.to_lowercase());
        } else if !current.is_empty() {
            if current.len() >= 2 {
                tokens.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.len() >= 2 {
        tokens.push(current);
    }
    tokens.truncate(20_000);
    tokens
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_text_has_small_distance() {
        let a = simhash64("the quick brown fox jumps over the lazy dog and keeps running");
        let b = simhash64("the quick brown fox jumps over the lazy dog and keeps running fast");
        let c = simhash64("completely different content about database indexes and storage");
        assert!(normalized_distance(a, b) < normalized_distance(a, c));
    }

    #[test]
    fn identical_text_matches_exactly() {
        let text = "alpha beta gamma delta epsilon";
        assert_eq!(simhash64(text), simhash64(text));
        assert_eq!(hamming_distance(simhash64(text), simhash64(text)), 0);
    }
}
