/// Path and process name glob matcher supporting `*`, `**`, and `?`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobPattern {
    raw: String,
    tokens: Vec<Token>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    AnyRecursive, // **
    AnySegment,   // *
    AnyChar,      // ?
    Literal(char),
}

impl GlobPattern {
    pub fn new(pattern: &str) -> Self {
        let mut tokens = Vec::new();
        let chars: Vec<char> = pattern.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' => {
                    if i + 1 < chars.len() && chars[i + 1] == '*' {
                        if !matches!(tokens.last(), Some(Token::AnyRecursive)) {
                            tokens.push(Token::AnyRecursive);
                        }
                        i += 2;
                        // Collapse trailing slash after ** so "**/foo" matches both "foo" and "a/b/foo"
                        if i < chars.len() && chars[i] == '/' {
                            tokens.push(Token::Literal('/'));
                            i += 1;
                        }
                    } else {
                        if !matches!(tokens.last(), Some(Token::AnySegment)) {
                            tokens.push(Token::AnySegment);
                        }
                        i += 1;
                    }
                }
                '?' => {
                    tokens.push(Token::AnyChar);
                    i += 1;
                }
                c => {
                    tokens.push(Token::Literal(c));
                    i += 1;
                }
            }
        }
        Self {
            raw: pattern.to_string(),
            tokens,
        }
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn matches(&self, text: &str) -> bool {
        let input: Vec<char> = text.chars().collect();
        let m = self.tokens.len();
        let n = input.len();
        let mut dp = vec![vec![false; n + 1]; m + 1];
        dp[0][0] = true;

        for i in 1..=m {
            match self.tokens[i - 1] {
                Token::AnyRecursive | Token::AnySegment => {
                    dp[i][0] = dp[i - 1][0];
                }
                Token::Literal('/') => {
                    // Allow leading "**/..." to match zero directories
                    if i >= 2 && self.tokens[i - 2] == Token::AnyRecursive {
                        dp[i][0] = dp[i - 2][0];
                    }
                }
                _ => {}
            }
            for j in 1..=n {
                match self.tokens[i - 1] {
                    Token::AnyRecursive => {
                        dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
                    }
                    Token::AnySegment => {
                        dp[i][j] = dp[i - 1][j] || (input[j - 1] != '/' && dp[i][j - 1]);
                    }
                    Token::AnyChar => {
                        dp[i][j] = input[j - 1] != '/' && dp[i - 1][j - 1];
                    }
                    Token::Literal(c) => {
                        let direct = input[j - 1] == c && dp[i - 1][j - 1];
                        let skip_slash = c == '/'
                            && i >= 2
                            && self.tokens[i - 2] == Token::AnyRecursive
                            && dp[i - 2][j];
                        dp[i][j] = direct || skip_slash;
                    }
                }
            }
        }
        dp[m][n]
    }
}
