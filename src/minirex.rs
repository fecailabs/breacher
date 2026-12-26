#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Literal(char),
    Any,
    Repeat { node: Box<Node>, min: usize },
}

pub struct Pattern {
    nodes: Vec<Node>,
}

impl Pattern {
    pub fn compile(pattern: &str) -> Result<Pattern, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut nodes = Vec::new();
        let mut cursor = 0;
        while cursor < chars.len() {
            let node = match chars[cursor] {
                '\\' => {
                    cursor += 1;
                    if cursor >= chars.len() {
                        return Err("dangling escape at end of pattern".to_string());
                    }
                    Node::Literal(chars[cursor])
                }
                '*' | '+' => {
                    if nodes
                        .last()
                        .is_some_and(|last| matches!(last, Node::Repeat { .. }))
                    {
                        return Err("nested quantifiers are not supported".to_string());
                    }
                    Node::Literal(chars[cursor])
                }
                '.' => Node::Any,
                other => Node::Literal(other),
            };
            cursor += 1;
            if cursor < chars.len() && (chars[cursor] == '*' || chars[cursor] == '+') {
                if !matches!(node, Node::Literal(_) | Node::Any) {
                    return Err("nested quantifiers are not supported".to_string());
                }
                let min = if chars[cursor] == '*' { 0 } else { 1 };
                cursor += 1;
                nodes.push(Node::Repeat {
                    node: Box::new(node),
                    min,
                });
            } else {
                nodes.push(node);
            }
        }
        Ok(Pattern { nodes })
    }

    pub fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        for start in 0..=chars.len() {
            if match_nodes(&self.nodes, &chars[start..]) {
                return true;
            }
        }
        false
    }
}

fn match_nodes(nodes: &[Node], chars: &[char]) -> bool {
    match nodes.first() {
        None => true,
        Some(Node::Literal(expected)) => {
            !chars.is_empty() && chars[0] == *expected && match_nodes(&nodes[1..], &chars[1..])
        }
        Some(Node::Any) => !chars.is_empty() && match_nodes(&nodes[1..], &chars[1..]),
        Some(Node::Repeat { node, min }) => {
            let mut count = chars.len();
            loop {
                if count >= *min && match_nodes(&nodes[1..], &chars[count..]) {
                    return true;
                }
                if count == 0 {
                    return false;
                }
                count -= 1;
                if !matches_exactly(node, &chars[count]) {
                    return false;
                }
            }
        }
    }
}

fn matches_exactly(node: &Node, item: &char) -> bool {
    match node {
        Node::Literal(expected) => expected == item,
        Node::Any => true,
        Node::Repeat { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_dot_matches_literal_dot_only() {
        let pattern = Pattern::compile(r"Apache/2\.4\.4").unwrap();
        assert!(pattern.is_match("Apache/2.4.4 (Unix)"));
        assert!(pattern.is_match("Server: Apache/2.4.4"));
        assert!(!pattern.is_match("Apache/2x4y4"));
    }

    #[test]
    fn dot_wildcard_matches_any_character() {
        let pattern = Pattern::compile("2.4").unwrap();
        assert!(pattern.is_match("2.4"));
        assert!(pattern.is_match("2x4"));
        assert!(!pattern.is_match("24"));
    }

    #[test]
    fn star_quantifier_matches_zero_or_more() {
        let pattern = Pattern::compile("NGINX.*").unwrap();
        assert!(pattern.is_match("NGINX"));
        assert!(pattern.is_match("NGINX/1.25.3"));
        assert!(!pattern.is_match("lighttpd"));
    }

    #[test]
    fn plus_quantifier_requires_one() {
        let pattern = Pattern::compile("v.+").unwrap();
        assert!(pattern.is_match("v123"));
        assert!(!pattern.is_match("v"));
        assert!(!pattern.is_match("nginx"));
    }

    #[test]
    fn literal_only_pattern_matches_substrings() {
        let pattern = Pattern::compile("lighttpd").unwrap();
        assert!(pattern.is_match("lighttpd/1.4.69"));
        assert!(!pattern.is_match("nginx/1.25.3"));
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        assert!(Pattern::compile("abc\\").is_err());
        assert!(Pattern::compile("a**").is_err());
    }
}
