// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Michael Hoyt

//! The sync ignore rules: built-in defaults plus the user's
//! `~/.y4y0ignore` file, matched `.gitignore`-style against guest
//! absolute paths (`/home/user/...`).
//!
//! Pattern syntax (one pattern per line; blank lines and lines starting
//! with `#` are comments; trailing whitespace is trimmed):
//!
//! - `pattern` — ignore matching files and directories.
//! - `pattern/` — match directories only (and therefore everything
//!   under them).
//! - `!pattern` — re-include: a later negation overrides an earlier
//!   ignore (including a built-in default). `\!` and `\#` at the start
//!   of a line are literal.
//! - A pattern with no `/` (other than a trailing one) matches the
//!   file or directory name at any depth: `*.log` ignores every
//!   `*.log` file anywhere.
//! - A pattern with a `/` is anchored at the filesystem root: match it
//!   against the whole absolute path. A leading `/` is optional and
//!   means the same (`home/user/cache/` = `/home/user/cache/`).
//! - Globs: `*` matches any run of characters except `/`; `?` matches
//!   one character except `/`; `**` as a whole path segment matches
//!   any number of path segments (including zero), so `a/**/b` matches
//!   `a/b`, `a/x/b` and `a/x/y/b`, and a trailing `/**` matches
//!   everything under a directory. Character classes (`[...]`) are
//!   not supported and match literally.
//!
//! A pattern also ignores everything under a directory it matches, so
//! excluding a directory excludes its subtree unless a later negation
//! re-includes something inside it. When several patterns match, the
//! LAST one wins (built-in defaults first, then the user file top to
//! bottom).
//!
//! Built-in defaults (always applied, overridable by `!` negation in
//! the user file): the read-only OS image directories `/usr`, `/bin`,
//! `/sbin`, `/lib`; the virtual filesystems `/proc`, `/sys`, `/dev`;
//! the ephemeral tmpfs dirs `/run`, `/tmp`, `/var/run`, `/var/tmp`,
//! `/var/cache`; root-only system files the normal user cannot read
//! (package locks, `/etc/shadow` and friends, `/etc/sudoers.d/`,
//! `/etc/ssl/private/`, the `/var/log/` tree, `/root/`), including
//! their copies in distro overlay upper layers under
//! `/data/distros/*/upper/`; overlayfs internals
//! (`/data/distros/*/work/`, `/data/lost+found`); and y4y0-cloud's
//! own metadata files (the local manifest, state, session, and
//! config files), so a sync never uploads its own metadata.

/// One parsed ignore rule.
#[derive(Clone, Debug, PartialEq)]
pub struct IgnoreRule {
    /// `!pattern`: match means "do not ignore".
    pub negate: bool,
    /// Pattern ended in `/`: matches directories only.
    pub dir_only: bool,
    /// Pattern contains a `/` (leading or middle): anchored at root.
    pub anchored: bool,
    /// The glob pattern, without `!`, trailing `/`, or leading `/`.
    pub pattern: String,
}

/// An ordered rule set; the last matching rule decides.
#[derive(Clone, Debug, Default)]
pub struct IgnoreSet {
    pub rules: Vec<IgnoreRule>,
}

/// Directory prefixes always excluded by default.
pub const DEFAULT_IGNORE_DIRS: [&str; 12] = [
    "/usr/", "/bin/", "/sbin/", "/lib/", "/proc/", "/sys/", "/dev/", "/run/", "/tmp/",
    "/var/run/", "/var/tmp/", "/var/cache/",
];

/// Further patterns always excluded by default: root-only system
/// files the normal user cannot read (so `--sync` never attempts
/// them and never warns about them), logs, and overlayfs internals.
/// The `**/`-prefixed patterns match both the live path (where `**`
/// consumes zero segments, e.g. `/etc/shadow`) and the same file in
/// a distro overlay upper layer (e.g.
/// `/data/distros/debian/upper/etc/shadow`); the basename patterns
/// (`lock`, ...) match at any depth for the same reason.
pub const DEFAULT_IGNORE_PATTERNS: [&str; 17] = [
    // dpkg/apt locks, including the triggers lock and the passwd
    // lock (the apt archives lock also sits under `**/var/cache/`).
    "lock",
    "lock-frontend",
    "**/triggers/Lock",
    ".pwd.lock",
    // Sensitive system files, live and in overlay upper layers.
    "**/etc/shadow",
    "**/etc/gshadow",
    "**/etc/passwd-",
    "**/etc/security/opasswd",
    "**/etc/sudoers",
    "**/etc/sudoers.d/",
    "**/etc/ssl/private/",
    // Logs, and the cache tree in overlay upper layers (which holds
    // the apt archives lock/partial dir and the debconf passwords).
    "**/var/log/",
    "**/var/cache/",
    "**/var/cache/debconf/passwords.dat",
    // Overlayfs internals and root's home directory.
    "/data/distros/*/work/",
    "/data/lost+found/",
    "/root/",
];

/// Parse one ignore-file line. Returns `None` for blank lines and
/// comments. `\!` / `\#` at the start are literal (no negation / not a
/// comment).
pub fn parse_ignore_line(line: &str) -> Option<IgnoreRule> {
    let raw = line.trim_end();
    if raw.trim().is_empty() {
        return None;
    }
    // `\!` / `\#` at the start are literal: the pattern keeps the
    // punctuation and is neither a negation nor a comment.
    if let Some(rest) = raw.strip_prefix("\\!") {
        return finish_rule(format!("!{rest}"), false);
    }
    if let Some(rest) = raw.strip_prefix("\\#") {
        return finish_rule(format!("#{rest}"), false);
    }
    if raw.starts_with('#') {
        return None;
    }
    let (negate, body) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    finish_rule(body.to_string(), negate)
}

/// Turn a pattern body (no `!`, no leading `\`) into a rule.
fn finish_rule(body: String, negate: bool) -> Option<IgnoreRule> {
    let body = body.trim_end();
    if body.is_empty() {
        return None;
    }
    let dir_only = body.ends_with('/');
    let core = body.trim_end_matches('/');
    if core.is_empty() {
        return None;
    }
    // Anchored when a slash remains anywhere (leading or middle).
    let anchored = core.contains('/');
    let pattern = core.trim_start_matches('/').to_string();
    if pattern.is_empty() {
        return None;
    }
    Some(IgnoreRule {
        negate,
        dir_only,
        anchored,
        pattern,
    })
}

/// Parse ignore-file text into rules, in file order.
pub fn parse_ignore_text(text: &str) -> Vec<IgnoreRule> {
    text.lines().filter_map(parse_ignore_line).collect()
}

impl IgnoreSet {
    /// The built-in defaults only. `metadata_paths` are guest absolute
    /// paths of y4y0-cloud's own files (local manifest, state,
    /// session, config, legacy snapshot) excluded exactly.
    pub fn defaults(metadata_paths: &[String]) -> IgnoreSet {
        let mut rules: Vec<IgnoreRule> = Vec::new();
        for dir in &DEFAULT_IGNORE_DIRS {
            if let Some(rule) = parse_ignore_line(dir) {
                rules.push(rule);
            }
        }
        for pattern in &DEFAULT_IGNORE_PATTERNS {
            if let Some(rule) = parse_ignore_line(pattern) {
                rules.push(rule);
            }
        }
        for path in metadata_paths {
            let pattern = path.trim_start_matches('/');
            if !pattern.is_empty() {
                rules.push(IgnoreRule {
                    negate: false,
                    dir_only: false,
                    anchored: true,
                    pattern: pattern.to_string(),
                });
            }
        }
        IgnoreSet { rules }
    }

    /// Append user rules after these (they win as later matches).
    pub fn extend(&mut self, rules: Vec<IgnoreRule>) {
        self.rules.extend(rules);
    }

    /// Whether `guest_path` (absolute, `/`-separated, no trailing
    /// slash) is ignored. `is_dir` says the path itself is a directory.
    pub fn is_ignored(&self, guest_path: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule_matches(rule, guest_path, is_dir) {
                ignored = !rule.negate;
            }
        }
        ignored
    }

    /// Whether any negation rule could re-include something at or
    /// under `guest_dir`. The walker uses this to avoid pruning an
    /// ignored directory that a negation might reach into; with no
    /// negation rules at all it always answers false (prune freely).
    pub fn may_contain_unignored(&self, guest_dir: &str) -> bool {
        for rule in &self.rules {
            if !rule.negate {
                continue;
            }
            if negation_may_apply(rule, guest_dir) {
                return true;
            }
        }
        false
    }
}

/// Does a negation rule possibly match `guest_dir` itself or something
/// under it? Conservative: true unless the pattern is anchored and its
/// literal prefix already diverges from the directory.
fn negation_may_apply(rule: &IgnoreRule, guest_dir: &str) -> bool {
    if !rule.anchored {
        // Basename patterns can match at any depth below (or at) the dir.
        return true;
    }
    let dir_segments: Vec<&str> = guest_dir.split('/').filter(|s| !s.is_empty()).collect();
    let pat_segments: Vec<&str> = rule.pattern.split('/').collect();
    // Walk both segment lists; `**` in the pattern can consume any
    // number of directory segments, so it always may apply.
    let mut pi = 0usize;
    let mut di = 0usize;
    while pi < pat_segments.len() {
        let pat = pat_segments[pi];
        if pat == "**" {
            return true;
        }
        if di >= dir_segments.len() {
            // Pattern is deeper than the directory: it targets
            // something under it (if the shared prefix matched so far).
            return true;
        }
        if !segment_match(pat, dir_segments[di]) {
            return false;
        }
        pi += 1;
        di += 1;
    }
    // Pattern exhausted: it matched the directory itself (or a prefix
    // of it, when the pattern is shorter — covered above only when
    // di <= len; a shorter pattern matching an ancestor also matches
    // everything under it, including this directory's contents).
    true
}

/// Whether `rule` matches `guest_path`. A match on any ancestor
/// directory counts (excluding a directory excludes its subtree);
/// dir-only rules match ancestors and the path itself when it is a
/// directory, never a plain file at the path itself.
fn rule_matches(rule: &IgnoreRule, guest_path: &str, is_dir: bool) -> bool {
    let segments: Vec<&str> = guest_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    if rule.anchored {
        let pat: Vec<&str> = rule.pattern.split('/').collect();
        // Every prefix of the path (each ancestor, then the path
        // itself) is a candidate; only the last prefix is the file
        // itself when the path is not a directory.
        for end in 1..=segments.len() {
            let is_last = end == segments.len();
            if is_last && !is_dir && rule.dir_only {
                continue;
            }
            if glob_match(&pat, &segments[..end]) {
                return true;
            }
        }
        false
    } else {
        // Single-segment pattern: matches any component. The last
        // component is the path itself (dir-only needs a directory).
        for (i, seg) in segments.iter().enumerate() {
            let is_last = i == segments.len() - 1;
            if is_last && !is_dir && rule.dir_only {
                continue;
            }
            if segment_match(&rule.pattern, seg) {
                return true;
            }
        }
        false
    }
}

/// Match pattern segments against path segments, where a `**` segment
/// matches zero or more whole segments.
fn glob_match(pattern: &[&str], path: &[&str]) -> bool {
    if pattern.is_empty() {
        return path.is_empty();
    }
    if pattern[0] == "**" {
        // Zero segments, or consume one and stay on `**`.
        if glob_match(&pattern[1..], path) {
            return true;
        }
        return !path.is_empty() && glob_match(pattern, &path[1..]);
    }
    if path.is_empty() {
        return false;
    }
    segment_match(pattern[0], path[0]) && glob_match(&pattern[1..], &path[1..])
}

/// Match one segment against a glob where `*` matches any run (a `**`
/// inside a segment behaves like `*`) and `?` matches one character.
/// Classic wildcard match with backtracking, on chars.
fn segment_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    // Greedy match remembering the last `*` for backtracking.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (usize::MAX, 0usize);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = pi;
            star_ti = ti;
            pi += 1;
        } else if star_pi != usize::MAX {
            pi = star_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(text: &str) -> IgnoreSet {
        let mut s = IgnoreSet::defaults(&["home/user/y4y0-cloud/manifest.json".to_string()]);
        s.extend(parse_ignore_text(text));
        s
    }

    fn default_only() -> IgnoreSet {
        IgnoreSet::defaults(&["home/user/y4y0-cloud/manifest.json".to_string()])
    }

    #[test]
    fn defaults_exclude_os_and_metadata() {
        let s = default_only();
        for p in [
            "/usr/bin/sh",
            "/bin/sh",
            "/sbin/init",
            "/lib/libc.so",
            "/proc/self/status",
            "/sys/kernel/x",
            "/dev/null",
            "/run/x.pid",
            "/tmp/scratch",
            "/var/run/x",
            "/var/tmp/x",
            "/var/cache/apt/x",
            "/home/user/y4y0-cloud/manifest.json",
        ] {
            assert!(s.is_ignored(p, false), "{p} must be ignored by default");
        }
        for p in [
            "/home/user/notes.txt",
            "/home/user/.config/y4y0/settings.json",
            "/data/blob.bin",
            "/etc/hosts",
            "/var/lib/kw/y4y0-cloud.log",
            "/home/user/y4y0-cloud/other.txt",
        ] {
            assert!(!s.is_ignored(p, false), "{p} must not be ignored");
        }
        assert!(s.is_ignored("/usr", true));
        assert!(s.is_ignored("/home/user/y4y0-cloud", true) == false);
    }

    #[test]
    fn defaults_exclude_root_only_paths_live_and_overlay() {
        // Every path --sync once warned about as unreadable in a real
        // guest, in both its live form and its overlay upper-layer
        // copy, must be ignored by default so the walk never tries
        // to read it.
        let s = default_only();
        for p in [
            "/data/distros/debian/upper/var/cache/apt/archives/lock",
            "/data/distros/debian/upper/var/cache/debconf/passwords.dat",
            "/data/distros/debian/upper/var/lib/dpkg/lock",
            "/data/distros/debian/upper/var/lib/dpkg/lock-frontend",
            "/data/distros/debian/upper/var/lib/dpkg/triggers/Lock",
            "/data/distros/debian/upper/var/log/apt/term.log",
            "/data/distros/debian/upper/etc/.pwd.lock",
            "/data/distros/debian/upper/etc/gshadow",
            "/data/distros/debian/upper/etc/passwd-",
            "/data/distros/debian/upper/etc/shadow",
            "/data/distros/debian/upper/etc/sudoers",
            "/data/distros/debian/upper/etc/security/opasswd",
            "/data/distros/debian/upper/etc/sudoers.d/kw-user",
            "/etc/.pwd.lock",
            "/etc/gshadow",
            "/etc/passwd-",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/security/opasswd",
            "/etc/sudoers.d/README",
            "/var/lib/dpkg/lock",
            "/var/lib/dpkg/lock-frontend",
            "/var/lib/dpkg/triggers/Lock",
            "/var/log/btmp",
            "/var/log/apt/term.log",
        ] {
            assert!(s.is_ignored(p, false), "{p} must be ignored by default");
        }
        for p in [
            "/data/distros/debian/upper/var/cache",
            "/data/distros/debian/upper/var/cache/apt/archives/partial",
            "/data/distros/debian/upper/var/log",
            "/data/distros/debian/upper/etc/ssl/private",
            "/data/distros/debian/work",
            "/data/distros/debian/work/work",
            "/data/lost+found",
            "/etc/ssl/private",
            "/etc/sudoers.d",
            "/root",
            "/var/log",
            "/var/log/apt",
        ] {
            assert!(s.is_ignored(p, true), "{p} must be ignored by default");
        }
        // Ordinary user files still sync, live and in the upper layer.
        for p in [
            "/home/user/notes.txt",
            "/home/user/lockfile.txt",
            "/data/blob.bin",
            "/data/distros/debian/upper/home/user/notes.txt",
            "/etc/hosts",
            "/etc/ssl/cert.pem",
            "/var/lib/dpkg/status",
        ] {
            assert!(!s.is_ignored(p, false), "{p} must not be ignored");
        }
        // A user negation still overrides a new default.
        let s = set("!/var/log/keep.txt\n");
        assert!(!s.is_ignored("/var/log/keep.txt", false));
        assert!(s.is_ignored("/var/log/btmp", false));
    }

    #[test]
    fn dir_pattern_excludes_subtree() {
        let s = set("/home/user/cache/\n");
        assert!(s.is_ignored("/home/user/cache", true));
        assert!(s.is_ignored("/home/user/cache/big.bin", false));
        assert!(s.is_ignored("/home/user/cache/sub/x", false));
        assert!(!s.is_ignored("/home/user/cachefile", false));
        assert!(!s.is_ignored("/home/user/other/cache/x", false));
    }

    #[test]
    fn basename_and_glob_patterns() {
        let s = set("*.log\n?.tmp\nbuild*\n");
        assert!(s.is_ignored("/home/user/a.log", false));
        assert!(s.is_ignored("/a/b/c.log", false));
        assert!(!s.is_ignored("/home/user/a.txt", false));
        assert!(s.is_ignored("/x/y.tmp", false));
        assert!(!s.is_ignored("/x/yy.tmp", false));
        assert!(s.is_ignored("/repo/build-out", true));
        assert!(s.is_ignored("/repo/build-out/f.o", false));
    }

    #[test]
    fn double_star_patterns() {
        let s = set("/data/**/scratch*\n**/deep.txt\n");
        assert!(s.is_ignored("/data/scratch1", false));
        assert!(s.is_ignored("/data/a/b/scratch-2", false));
        assert!(!s.is_ignored("/data/a/keep.txt", false));
        assert!(s.is_ignored("/deep.txt", false));
        assert!(s.is_ignored("/a/b/deep.txt", false));
    }

    #[test]
    fn negation_reincludes_and_last_match_wins() {
        let s = set("*.log\n!important.log\n");
        assert!(s.is_ignored("/a/x.log", false));
        assert!(!s.is_ignored("/a/important.log", false));
        // Later ignore wins again.
        let s = set("*.log\n!important.log\nimportant.log\n");
        assert!(s.is_ignored("/a/important.log", false));
        // Negation inside an excluded directory re-includes one file.
        let s = set("/home/user/cache/\n!/home/user/cache/keep.txt\n");
        assert!(s.is_ignored("/home/user/cache/junk", false));
        assert!(!s.is_ignored("/home/user/cache/keep.txt", false));
    }

    #[test]
    fn negation_overrides_defaults() {
        let s = set("!/var/cache/apt/lists/keep\n");
        assert!(!s.is_ignored("/var/cache/apt/lists/keep", false));
        assert!(s.is_ignored("/var/cache/apt/other", false));
        assert!(s.may_contain_unignored("/var/cache"));
        assert!(s.may_contain_unignored("/var/cache/apt/lists"));
    }

    #[test]
    fn unanchored_dir_pattern_matches_at_any_depth() {
        let s = set("cache/\n");
        assert!(s.is_ignored("/a/b/cache/x.bin", false));
        assert!(s.is_ignored("/cache", true));
        // A plain file named like the pattern is kept (dir-only).
        assert!(!s.is_ignored("/a/cache", false));
    }

    #[test]
    fn comments_blanks_and_escapes() {
        let s = set("# comment\n\n   \n\\#hash\n\\!bang\n");
        assert!(s.is_ignored("/x/#hash", false));
        assert!(s.is_ignored("/x/!bang", false));
        assert!(!s.is_ignored("/x/# comment", false));
    }

    #[test]
    fn pruning_decision() {
        // No negation anywhere: walker may prune every ignored dir.
        assert!(!default_only().may_contain_unignored("/usr"));
        // A basename negation could apply anywhere.
        let s = set("!*.log\n");
        assert!(s.may_contain_unignored("/usr"));
        assert!(s.may_contain_unignored("/anything/deep"));
        // An anchored negation elsewhere does not force descent here.
        let s = set("!/home/user/keep.txt\n");
        assert!(!s.may_contain_unignored("/usr"));
        assert!(s.may_contain_unignored("/home/user"));
        assert!(s.may_contain_unignored("/home"));
    }

    #[test]
    fn parse_line_shapes() {
        let r = parse_ignore_line("!/a/b/").unwrap();
        assert!(r.negate && r.dir_only && r.anchored);
        assert_eq!(r.pattern, "a/b");
        let r = parse_ignore_line("*.log").unwrap();
        assert!(!r.negate && !r.dir_only && !r.anchored);
        let r = parse_ignore_line("a/b").unwrap();
        assert!(r.anchored && !r.dir_only);
        assert!(parse_ignore_line("# only a comment").is_none());
        assert!(parse_ignore_line("   ").is_none());
        assert!(parse_ignore_line("!").is_none());
        assert!(parse_ignore_line("/").is_none());
    }
}
