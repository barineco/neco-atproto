#[derive(Debug, PartialEq, Eq)]
pub enum Invocation {
    Help(Option<String>),
    Version,
    Repl,
    Config(ConfigInvocation),
    LoginAppPassword { identifier: String },
    LoginOAuth { handle: String, no_browser: bool },
    Whoami { verbose: bool },
    Read(crate::read::ReadInvocation),
    Post { text: String, yes: bool },
    Logout { force: bool },
    Goal(crate::goal::GoalInvocation),
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigInvocation {
    Get { key: String },
    Set { key: String, value: String },
    Unset { key: String },
    List,
    Path,
}
