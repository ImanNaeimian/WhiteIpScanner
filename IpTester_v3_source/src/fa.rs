//! egui shapes Persian correctly, but draws a whole right-to-left line backwards,
//! including any Latin words and numbers in it. Reversing those runs here makes
//! them come out the right way. Persian strings must START with a Persian word.
pub fn fa(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let joins = |c: char| c.is_ascii_alphanumeric() || " ._-/:".contains(c);
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_alphanumeric() {
            let mut end = i;
            let mut j = i;
            while j < chars.len() && joins(chars[j]) {
                if chars[j].is_ascii_alphanumeric() {
                    end = j;
                }
                j += 1;
            }
            out.extend(chars[i..=end].iter().rev());
            i = end + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn reverses_only_latin_runs() {
        assert_eq!(super::fa("عدد Speed top یعنی IP، ۳"), "عدد pot deepS یعنی PI، ۳");
    }
}
