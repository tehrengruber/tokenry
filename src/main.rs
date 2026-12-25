//! tokenry: a forward-auth backend that checks tokens.
//!
//! Two routes on one socket. `GET /verify` answers the proxy's auth subrequest
//! by looking the client's user and app id up in an ini file of a section a
//! user and a line a grant: an empty 200 or an empty 401. `POST /tokens` adds
//! a line.

use std::fs::{self, File};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use configparser::ini::Ini;
use sha2::{Digest, Sha256};
use tiny_http::{Header, Request, Response, Server};

/// The three header names are fixed, so the proxy and this cannot be told
/// different ones.
const USER_HEADER: &str = "X-Tokenry-User";
const APPID_HEADER: &str = "X-Tokenry-AppId";
const TOKEN_HEADER: &str = "X-Tokenry-Token";
const TOKEN_BYTES: usize = 32;
const USER_LIMIT: usize = 128;
const APPID_LIMIT: usize = 64;
/// How many characters of a digest a log line may carry.
const HASH_HEAD: usize = 8;
/// Where configparser puts keys that come before any `[section]`: both keys of
/// the config file. The token file has a section a user.
const DEFAULT_SECTION: &str = "default";

type Answer = Response<Cursor<Vec<u8>>>;
type Decision = Result<Answer, Answer>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("tokenry: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(path), None) = (arguments.next(), arguments.next()) else {
        return Err("usage: tokenry /etc/tokenry/<instance>.conf".to_string());
    };
    let config = Config::load(Path::new(&path))?;
    // A file that cannot be read or parsed fails the start, which systemd
    // reports at `systemctl start`; and a line deleted while this runs takes
    // effect at the next start, not the next request.
    let mut tokens = load(&config.token_file)?;
    let server = Server::from_listener(from_systemd()?, None)
        .map_err(|error| format!("the socket systemd passed is not usable: {error}"))?;
    eprintln!("serving");
    for request in server.incoming_requests() {
        handle(&config, &mut tokens, request);
    }
    Ok(())
}

/// The descriptor `tokenry@.socket` bound and passed. Socket activation is also
/// what keeps the proxy from racing this at boot.
fn from_systemd() -> Result<UnixListener, String> {
    let count = std::env::var("LISTEN_FDS")
        .map_err(|_| "no LISTEN_FDS: this service is started by tokenry@.socket".to_string())?;
    // Checked, or an inherited LISTEN_FDS from some ancestor would make this
    // process adopt whatever happens to be on fd 3.
    let for_pid = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok());
    if for_pid != Some(std::process::id()) {
        return Err(format!(
            "LISTEN_FDS is set but LISTEN_PID names {for_pid:?}, not this process"
        ));
    }
    if count != "1" {
        return Err(format!(
            "systemd passed {count} socket(s); this service wants exactly one"
        ));
    }
    // SAFETY: systemd passes descriptors from 3 up, LISTEN_PID has just been
    // checked against this pid, and this is the only place that takes fd 3.
    Ok(unsafe { UnixListener::from_raw_fd(3) })
}

struct Config {
    token_prefix: String,
    token_file: PathBuf,
}

impl Config {
    fn load(path: &Path) -> Result<Config, String> {
        let say = |message: String| format!("{}: {message}", path.display());
        let text = fs::read_to_string(path).map_err(|error| say(error.to_string()))?;
        let mut ini = Ini::new_cs();
        ini.read(text).map_err(say)?;
        // Refused rather than ignored: an unread key or section is a typo or a
        // setting from another version.
        for (section, keys) in ini.get_map_ref() {
            if section != DEFAULT_SECTION {
                return Err(say(format!("unknown section [{section}]")));
            }
            for key in keys.keys() {
                if key != "token_prefix" && key != "token_file" {
                    return Err(say(format!("unknown key {key:?}")));
                }
            }
        }
        let token_prefix = ini
            .get(DEFAULT_SECTION, "token_prefix")
            .ok_or_else(|| say("no token_prefix".to_string()))?;
        let token_file = PathBuf::from(
            ini.get(DEFAULT_SECTION, "token_file")
                .ok_or_else(|| say("no token_file".to_string()))?,
        );
        // Empty would pass the charset vacuously and make the check a verify
        // does against it a no-op.
        if token_prefix.is_empty() {
            return Err(say("token_prefix is empty".to_string()));
        }
        if !token_prefix.bytes().all(is_word_byte) {
            return Err(say(format!(
                "token_prefix {token_prefix:?} is not alphanumeric, - or _"
            )));
        }
        // Absolute, because the working directory is systemd's.
        if !token_file.is_absolute() {
            return Err(say(format!(
                "token_file {token_file:?} is not an absolute path"
            )));
        }
        Ok(Config {
            token_prefix,
            token_file,
        })
    }
}

/// The file replaced, never truncated in place: it holds every grant and is the
/// only copy, so a signal or a full disk partway through a plain write would
/// leave an empty file, or a cut section header the next start refuses.
fn replace(path: &Path, text: &str) -> std::io::Result<()> {
    let mut next = path.as_os_str().to_owned();
    next.push(".new");
    let next = PathBuf::from(next);
    let mut file = File::create(&next)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&next, path)?;
    // The rename needs flushing too, or a crash can leave the directory with
    // the old entry and the new file both.
    if let Some(directory) = path.parent() {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// The token file parsed, at startup and nowhere else.
fn load(path: &Path) -> Result<Ini, String> {
    let say = |message: String| format!("{}: {message}", path.display());
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        // An instance with no tokens yet, not a failure.
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(error) => return Err(say(error.to_string())),
    };
    // Case-sensitively, because a section name is a user: folded, `Alice` and
    // `alice` become one user and either's token verifies as the other.
    duplicated_grant(&text).map_err(say)?;
    let mut ini = Ini::new_cs();
    ini.read(text).map_err(say)?;
    for (user, grants) in ini.get_map_ref() {
        for (appid, hash) in grants {
            if hash.is_none() {
                return Err(say(format!("{user}:{appid} has no digest")));
            }
        }
    }
    Ok(ini)
}

/// Two lines with the same key leave the parser holding only the last, so `cat`
/// would show a dead line beside a live one and deleting the dead one would
/// look like a revocation without being one. The parser does not report it, so
/// the raw text is where it has to be caught.
fn duplicated_grant(text: &str) -> Result<(), String> {
    let mut section = String::new();
    let mut seen = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            // Where the parser ends a section name, so this sees the sections
            // it sees.
            if let Some(end) = line.rfind(']') {
                section = line[1..end].to_string();
            }
        } else if let Some((key, _)) = line.split_once('=') {
            let grant = format!("{section}:{}", key.trim());
            if seen.contains(&grant) {
                return Err(format!("{grant} is given more than once"));
            }
            seen.push(grant);
        }
    }
    Ok(())
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// SHA-256 of the token as presented, prefix included, as unpadded base64url --
/// unpadded because a trailing `=` in a key would be the `=` a line splits on.
fn digest(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Shown once, in the 201, and never recoverable.
fn mint(prefix: &str) -> Result<String, String> {
    let mut raw = [0u8; TOKEN_BYTES];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut raw))
        .map_err(|error| format!("/dev/urandom: {error}"))?;
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw)))
}

/// A user is a section header in the token file, so a character that would end
/// that header, start a comment or split the line makes the name ambiguous --
/// and `#` or `;` in one writes a file the parser then refuses, which would
/// leave the service unable to start and every grant in it unreachable. A CA
/// that issues a CN containing one has its certificates refused here.
fn user_byte(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte) && !matches!(byte, b':' | b'[' | b']' | b'#' | b';')
}

fn appid_byte(byte: u8) -> bool {
    is_word_byte(byte) || byte == b'.'
}

fn check(field: &str, value: &str, limit: usize, allowed: fn(u8) -> bool) -> Result<(), String> {
    let why = if value.is_empty() {
        "is empty"
    } else if value.len() > limit {
        "is too long"
    } else if !value.bytes().all(allowed) {
        "has a character it may not contain"
    } else {
        return Ok(());
    };
    Err(format!("{field} {why}"))
}

fn refused(status: u16, body: &str) -> Answer {
    Response::from_string(format!("{body}\n")).with_status_code(status)
}

/// Logged, and never a 200: an internal failure refuses the request.
fn fault(detail: String) -> Answer {
    eprintln!("500 {detail}");
    refused(500, "internal error")
}

/// Every refusal on the verify path, whichever it is: a status and no body.
fn unauthorized() -> Answer {
    Response::from_data(Vec::new()).with_status_code(401)
}

/// The only 200, and empty: the proxy already holds the user and the app id in
/// the request it forwards on, so there is nothing to hand back.
fn allow() -> Answer {
    Response::from_data(Vec::new()).with_status_code(200)
}

/// An empty header is what a proxy sends for a certificate that did not verify.
fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn handle(config: &Config, tokens: &mut Ini, request: Request) {
    let path = request
        .url()
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    let headers = request.headers();
    let twice = duplicated(headers);
    let user = header(headers, USER_HEADER);
    let appid = header(headers, APPID_HEADER);
    let decision = match (request.method().as_str(), path.as_str()) {
        ("GET", "/verify") | ("HEAD", "/verify") if twice => {
            eprintln!("verify 401 a header is given more than once");
            Err(unauthorized())
        }
        ("POST", "/tokens") if twice => Err(refused(
            400,
            "a request may carry each of these headers only once",
        )),
        ("GET", "/verify") | ("HEAD", "/verify") => {
            verify(config, tokens, user, appid, header(headers, TOKEN_HEADER))
        }
        ("POST", "/tokens") => issue(config, tokens, user, appid),
        // A proxy's auth subrequest treats a 404 or a 405 as a refusal.
        (_, "/verify") | (_, "/tokens") => Err(refused(405, "method not allowed")),
        _ => Err(refused(404, "not found")),
    };
    // Nothing to do about a client that hung up mid-answer.
    let _ = request.respond(decision.unwrap_or_else(|refusal| refusal));
}

fn header<'h>(headers: &'h [Header], name: &'static str) -> Option<&'h str> {
    let header = headers.iter().find(|header| header.field.equiv(name))?;
    Some(header.value.as_str())
}

/// A proxy forwards every copy of a repeated header, and the last is what an
/// upstream usually reads: a request carrying two users would be checked as one
/// of them and served as the other.
fn duplicated(headers: &[Header]) -> bool {
    [USER_HEADER, APPID_HEADER, TOKEN_HEADER]
        .iter()
        .any(|name| headers.iter().filter(|h| h.field.equiv(name)).count() > 1)
}

/// The user and the app id are the client's own claim and the token is what
/// proves it.
fn verify(
    config: &Config,
    tokens: &Ini,
    user: Option<&str>,
    appid: Option<&str>,
    token: Option<&str>,
) -> Decision {
    let (Some(user), Some(appid), Some(token)) = (present(user), present(appid), present(token))
    else {
        eprintln!("verify 401 a header is missing");
        return Err(unauthorized());
    };
    // The same charsets as an issue, and before any of this reaches the log:
    // on this route all three headers are the client's own bytes.
    if check(USER_HEADER, user, USER_LIMIT, user_byte).is_err()
        || check(APPID_HEADER, appid, APPID_LIMIT, appid_byte).is_err()
    {
        eprintln!("verify 401 a header is not within its charset");
        return Err(unauthorized());
    }
    // A token issued under another prefix is not this instance's, so changing
    // token_prefix invalidates every token issued under the old one.
    if !token.starts_with(&config.token_prefix) {
        eprintln!("verify 401 {user}:{appid} wrong prefix");
        return Err(unauthorized());
    }
    let digest = digest(token);
    // A lookup, not a scan: the section is the user and the key the app id.
    if tokens.get(user, appid).as_deref() != Some(digest.as_str()) {
        eprintln!("verify 401 {user}:{appid} hash={}", head(&digest));
        return Err(unauthorized());
    }
    eprintln!("verify 200 {user}:{appid} hash={}", head(&digest));
    Ok(allow())
}

/// On this route the user is the proxy's, overwritten from the certificate it
/// verified; on a verify it is the client's own claim, which the token proves.
fn issue(config: &Config, tokens: &mut Ini, user: Option<&str>, appid: Option<&str>) -> Decision {
    let Some(user) = present(user) else {
        eprintln!("403 no {USER_HEADER} on the request: there is nobody to act for");
        return Err(refused(403, "the proxy set no user header on this request"));
    };
    if let Err(why) = check(USER_HEADER, user, USER_LIMIT, user_byte) {
        return Err(refused(400, &why));
    }
    let appid = present(appid).unwrap_or_default();
    if let Err(why) = check(APPID_HEADER, appid, APPID_LIMIT, appid_byte) {
        return Err(refused(400, &why));
    }

    // Replaces the grant: the old token stops verifying without a restart.
    let token = mint(&config.token_prefix).map_err(fault)?;
    let digest = digest(&token);
    // The whole file, from what is held with this grant set. Written before it
    // counts: a failed write leaves what is held matching what is on disk, and
    // the client sees the 500 and asks again. A hand edit made meanwhile is
    // lost here, since the file is written from memory.
    let mut updated = tokens.clone();
    updated.set(user, appid, Some(digest.clone()));
    replace(&config.token_file, &updated.writes())
        .map_err(|error| fault(format!("{}: {error}", config.token_file.display())))?;
    *tokens = updated;
    eprintln!("issue {user}:{appid} hash={}", head(&digest));
    Ok(Response::from_string(format!("{token}\n")).with_status_code(201))
}

fn head(digest: &str) -> &str {
    &digest[..HASH_HEAD.min(digest.len())]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One instance: a config, a token file in a directory of this test's own,
    /// and the grants it holds. No test needs a tempfile dependency.
    struct Instance {
        config: Config,
        tokens: Ini,
    }

    impl Instance {
        fn new(name: &str) -> Instance {
            let directory =
                std::env::temp_dir().join(format!("tokenry-test-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).expect("a directory for the test");
            let config = Config {
                token_prefix: "test_".to_string(),
                token_file: directory.join("tokens"),
            };
            let tokens = load(&config.token_file).expect("no file yet, so no grants");
            Instance { config, tokens }
        }

        fn issue(&mut self, user: Option<&str>, appid: Option<&str>) -> Decision {
            issue(&self.config, &mut self.tokens, user, appid)
        }

        fn verify(&self, user: Option<&str>, appid: Option<&str>, token: Option<&str>) -> Decision {
            verify(&self.config, &self.tokens, user, appid, token)
        }

        /// What a restart does, and the only thing that reads the file again.
        fn restart(&mut self) {
            self.tokens = load(&self.config.token_file).expect("the token file parses");
        }

        fn text(&self) -> String {
            fs::read_to_string(&self.config.token_file).expect("a token file")
        }
    }

    /// A config file written and read back, for what `Config::load` refuses.
    fn config_from(name: &str, text: &str) -> Result<Config, String> {
        let directory =
            std::env::temp_dir().join(format!("tokenry-conf-{}-{name}", std::process::id()));
        fs::create_dir_all(&directory).expect("a directory for the test");
        let path = directory.join("instance.conf");
        fs::write(&path, text).unwrap();
        Config::load(&path)
    }

    fn answer(decision: Decision) -> Answer {
        decision.unwrap_or_else(|refusal| refusal)
    }

    fn status(decision: Decision) -> u16 {
        answer(decision).status_code().0
    }

    fn body(answer: Answer) -> String {
        let mut body = String::new();
        answer
            .into_reader()
            .read_to_string(&mut body)
            .expect("a utf-8 body");
        body.trim().to_string()
    }

    fn issued(decision: Decision) -> String {
        let answer = answer(decision);
        assert_eq!(answer.status_code().0, 201);
        body(answer)
    }

    /// Every refusal on the verify path is this, and the 200 is this with a 200
    /// in it: a status code, an empty body and not a header of ours.
    fn is_bare(answer: Answer, expected: u16) {
        assert_eq!(answer.status_code().0, expected);
        for name in ["WWW-Authenticate", USER_HEADER, APPID_HEADER, TOKEN_HEADER] {
            let value = answer
                .headers()
                .iter()
                .find(|header| header.field.equiv(name))
                .map(|header| header.value.as_str().to_string());
            assert_eq!(value, None, "{name} came back");
        }
        assert_eq!(body(answer), "", "the body is not empty");
    }

    #[test]
    fn issue_then_verify_is_a_round_trip() {
        let mut instance = Instance::new("round-trip");
        let token = issued(instance.issue(Some("alice"), Some("app")));
        assert!(token.starts_with("test_"));
        // 32 bytes as unpadded base64url: ceil(32 * 8 / 6).
        assert_eq!(token.len(), "test_".len() + 43);

        is_bare(
            answer(instance.verify(Some("alice"), Some("app"), Some(&token))),
            200,
        );
        // And the same after a restart, from the file rather than from memory.
        instance.restart();
        is_bare(
            answer(instance.verify(Some("alice"), Some("app"), Some(&token))),
            200,
        );
    }

    /// Revoking takes a restart. Deleting the line alone leaves the grant in
    /// memory, where the lookup happens -- the token goes on verifying until
    /// the instance is restarted, and this is what pins that.
    #[test]
    fn a_revoked_token_fails_only_after_a_restart() {
        let mut instance = Instance::new("revoked");
        let token = issued(instance.issue(Some("alice"), Some("app")));
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&token))),
            200
        );

        let text = instance.text();
        let kept: String = text
            .lines()
            .filter(|line| !line.starts_with("app="))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(kept, text, "the line was not there to delete");
        fs::write(&instance.config.token_file, kept).unwrap();

        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&token))),
            200,
            "the file is read at startup, so the deletion is not seen yet"
        );
        instance.restart();
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&token))),
            401
        );
    }

    /// An issue writes the whole file from what is held, so an edit made in
    /// between is gone.
    #[test]
    fn an_issue_overwrites_a_hand_edit() {
        let mut instance = Instance::new("hand-edit");
        issued(instance.issue(Some("alice"), Some("app")));
        let text = instance.text();
        fs::write(
            &instance.config.token_file,
            format!("{text}[bob]\napp=Zz\n"),
        )
        .unwrap();

        issued(instance.issue(Some("alice"), Some("other")));
        let text = instance.text();
        assert!(!text.contains("[bob]"), "the hand edit survived: {text}");
    }

    /// One answer for a missing header, a wrong prefix, an unknown token and
    /// a token presented for the wrong grant: nothing says which it was.
    #[test]
    fn every_refusal_on_verify_is_an_empty_401() {
        let mut instance = Instance::new("refusals");
        let token = issued(instance.issue(Some("alice"), Some("app")));
        let token = Some(token.as_str());
        let cases: [(Option<&str>, Option<&str>, Option<&str>); 8] = [
            (None, Some("app"), token),
            (Some("alice"), None, token),
            (Some("alice"), Some("app"), None),
            (Some("  "), Some("app"), token),
            // The prefix is checked before the lookup.
            (Some("alice"), Some("app"), Some("other_nope")),
            (Some("alice"), Some("app"), Some("test_nope")),
            // A grant, not a credential for all the user has.
            (Some("alice"), Some("other"), token),
            (Some("bob"), Some("app"), token),
        ];
        for (user, appid, presented) in cases {
            is_bare(answer(instance.verify(user, appid, presented)), 401);
        }
    }

    /// On an issue the user is the proxy's, so an absent or empty header is
    /// refused rather than defaulted to anything.
    #[test]
    fn issuing_without_a_user_header_is_refused() {
        let mut instance = Instance::new("no-user");
        for absent in [None, Some(""), Some("   ")] {
            assert_eq!(status(instance.issue(absent, Some("app"))), 403);
        }
        // A colon or a bracket in the CN would make a section name ambiguous.
        for bad in ["host:role", "ad[min]", "alice]"] {
            assert_eq!(status(instance.issue(Some(bad), Some("app"))), 400);
        }
        // An app id that is absent, empty or not in the charset.
        for bad in [None, Some(""), Some("app id"), Some("app/1")] {
            assert_eq!(status(instance.issue(Some("alice"), bad)), 400);
        }
        // And nothing was written on the way.
        assert!(!instance.config.token_file.exists());
    }

    #[test]
    fn the_stored_value_is_never_the_token() {
        let mut instance = Instance::new("stored");
        let token = issued(instance.issue(Some("alice"), Some("app")));
        let text = instance.text();
        assert!(!text.contains(&token), "the file contains the token itself");
        // The shape writes() emits: a section a user, the digest the value.
        assert_eq!(text.trim(), format!("[alice]\napp={}", digest(&token)));
    }

    #[test]
    fn issuing_again_replaces_the_token() {
        let mut instance = Instance::new("taken");
        let first = issued(instance.issue(Some("alice"), Some("app")));
        let second = issued(instance.issue(Some("alice"), Some("app")));
        assert_ne!(first, second, "the same token came back");

        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&second))),
            200
        );
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&first))),
            401,
            "the replaced token still verifies"
        );
        instance.restart();
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&first))),
            401
        );
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&second))),
            200
        );

        // Another person may use the same app id.
        issued(instance.issue(Some("bob"), Some("app")));
    }

    /// A published SHA-256 vector in the encoding the file stores, so a change
    /// of digest or of encoding cannot pass unnoticed.
    #[test]
    fn the_digest_is_sha256_base64url() {
        assert_eq!(digest(""), "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
        assert_eq!(digest("abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
        assert!(!digest("abc").contains('='));
    }

    /// `Alice` and `alice` are two users, in memory and in the file alike. A
    /// parser that folded section names would make them one, and either's token
    /// would verify as the other -- a lookup that folds its own query the same
    /// way would go on answering 200 and hide it.
    #[test]
    fn a_user_and_a_digest_are_both_case_sensitive() {
        let mut instance = Instance::new("case");
        let token = issued(instance.issue(Some("Alice"), Some("app")));
        let text = instance.text();
        assert!(text.contains("[Alice]"), "the section was folded: {text}");
        assert_eq!(
            status(instance.verify(Some("Alice"), Some("app"), Some(&token))),
            200
        );
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&token))),
            401,
            "a lowercasing parser would take one user's token for another's"
        );

        // A fixed token, so this does not depend on what mint() produced, and
        // read from the file so the parser is in the path.
        let mut instance = Instance::new("case-digest");
        let token = "test_fixed";
        let key = digest(token);
        assert_eq!(key, "38x8AEFS8ldPtUGx-PyoBAb15pWo-plJej67ovZp6RY");
        assert!(key.chars().any(|c| c.is_ascii_uppercase()));
        fs::write(
            &instance.config.token_file,
            format!("[Anna Muster]\nphone.2 = {key}\n"),
        )
        .unwrap();
        instance.restart();
        assert_eq!(
            status(instance.verify(Some("Anna Muster"), Some("phone.2"), Some(token))),
            200
        );
    }

    /// The case the sections exist for, and the invariant they buy: no colon
    /// ever reaches the file.
    #[test]
    fn two_users_share_an_appid_and_the_file_has_no_colon() {
        let mut instance = Instance::new("shared-appid");
        let first = issued(instance.issue(Some("alice"), Some("app")));
        // The second issue writes the file from what is held, so the first
        // grant goes out through writes() and comes back through read().
        let second = issued(instance.issue(Some("bob"), Some("app")));
        instance.restart();
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&first))),
            200
        );
        assert_eq!(
            status(instance.verify(Some("bob"), Some("app"), Some(&second))),
            200
        );
        // Each is one user's: neither is the other's.
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&second))),
            401
        );
        let text = instance.text();
        assert_eq!(text.matches("app=").count(), 2);
        assert!(!text.contains(':'), "the colon reached the file: {text}");
    }

    /// The prefix is checked, so changing it in the config revokes everything
    /// issued under the old one.
    #[test]
    fn changing_the_prefix_invalidates_every_token() {
        let mut instance = Instance::new("prefix");
        let token = issued(instance.issue(Some("alice"), Some("app")));
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&token))),
            200
        );
        instance.config.token_prefix = "other_".to_string();
        assert_eq!(
            status(instance.verify(Some("alice"), Some("app"), Some(&token))),
            401
        );
    }

    /// A token file that cannot be parsed stops the start, where systemd
    /// reports it, rather than every request.
    #[test]
    fn a_bare_key_fails_the_start() {
        let instance = Instance::new("bare-key");
        fs::write(&instance.config.token_file, "[alice]\napp\n").unwrap();
        let error = load(&instance.config.token_file).unwrap_err();
        assert!(error.contains("alice:app has no digest"), "{error}");
    }

    /// `#` and `;` start a comment, so a user carrying one writes a file whose
    /// section header the parser then refuses: the instance would never start
    /// again and every grant in it, its only copy, would be unreachable. This
    /// is the one failure here that cannot be undone, so the ban is pinned
    /// both ways -- refused on the way in, and every accepted name proved to
    /// survive a write and a read.
    #[test]
    fn a_user_that_would_break_the_file_is_refused() {
        let mut instance = Instance::new("brick");
        for bad in [
            "svc#1", "svc;1", "a:b", "ad[min", "ad]min", "#svc", ";svc", "a#", "a;",
        ] {
            assert_eq!(
                status(instance.issue(Some(bad), Some("app"))),
                400,
                "{bad:?} was accepted"
            );
        }
        assert!(!instance.config.token_file.exists());

        // And what is accepted goes out and comes back.
        for good in ["Anna Muster", "svc-1", "a.b_c", "a/b", "a,b", "a(b)", "~a!"] {
            assert_eq!(
                status(instance.issue(Some(good), Some("app"))),
                201,
                "{good:?} was refused"
            );
        }
        let reread = load(&instance.config.token_file).expect("the file still parses");
        for good in ["Anna Muster", "svc-1", "a.b_c", "a/b", "a,b", "a(b)", "~a!"] {
            assert!(
                reread.get(good, "app").is_some(),
                "{good:?} did not survive"
            );
        }
    }

    /// A proxy forwards every copy of a repeated header. Reading the first
    /// while the upstream reads the last would check one user and serve
    /// another, so a request carrying two of any of the three is refused.
    #[test]
    fn a_repeated_header_is_caught() {
        let one = |name: &str, value: &str| {
            Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("a header")
        };
        let all_three = vec![
            one(USER_HEADER, "alice"),
            one(APPID_HEADER, "app"),
            one(TOKEN_HEADER, "test_x"),
        ];
        assert!(!duplicated(&all_three));
        for name in [USER_HEADER, APPID_HEADER, TOKEN_HEADER] {
            let mut repeated = all_three.clone();
            repeated.push(one(name, "bob"));
            assert!(duplicated(&repeated), "a second {name} was not caught");
        }
        // Case does not get a request past it, and other headers are not ours
        // to police.
        assert!(duplicated(&[
            one("x-tokenry-user", "alice"),
            one(USER_HEADER, "bob")
        ]));
        assert!(!duplicated(&[one("Accept", "a"), one("Accept", "b")]));
    }

    /// The parser keeps the last of two identical keys and reports neither, so
    /// `cat` would show a live line beside a dead one and deleting the dead one
    /// would look like a revocation.
    #[test]
    fn a_duplicate_grant_fails_the_start() {
        let instance = Instance::new("duplicate");
        fs::write(
            &instance.config.token_file,
            "[alice]\napp=first\napp=second\n",
        )
        .unwrap();
        let error = load(&instance.config.token_file).unwrap_err();
        assert!(
            error.contains("alice:app is given more than once"),
            "{error}"
        );

        // The same app id under two users is not a duplicate.
        fs::write(
            &instance.config.token_file,
            "[alice]\napp=first\n[bob]\napp=second\n",
        )
        .unwrap();
        assert!(load(&instance.config.token_file).is_ok());
    }

    /// An empty prefix passes the charset vacuously and every token starts with
    /// it, which would make the check a verify does a no-op.
    #[test]
    fn a_config_that_would_not_hold_is_refused() {
        let good = "token_prefix = test_\ntoken_file = /var/lib/tokenry/x/tokens\n";
        assert!(
            config_from("good", good).is_ok(),
            "a good config was refused"
        );
        for (name, text, expected) in [
            (
                "empty-prefix",
                "token_prefix =\ntoken_file = /x/t\n",
                "token_prefix is empty",
            ),
            ("no-prefix", "token_file = /x/t\n", "no token_prefix"),
            (
                "bad-prefix",
                "token_prefix = a b\ntoken_file = /x/t\n",
                "is not alphanumeric",
            ),
            (
                "relative",
                "token_prefix = t_\ntoken_file = x/t\n",
                "absolute",
            ),
            (
                "unknown-key",
                "token_prefix = t_\ntoken_file = /x/t\nnope = 1\n",
                "unknown key",
            ),
            // Only the default section is read, so a section would be ignored.
            (
                "section",
                "token_prefix = t_\ntoken_file = /x/t\n[extra]\nnope = 1\n",
                "unknown section",
            ),
        ] {
            let Err(error) = config_from(name, text) else {
                panic!("{name}: this config was accepted");
            };
            assert!(error.contains(expected), "{name}: {error}");
        }
    }
}
