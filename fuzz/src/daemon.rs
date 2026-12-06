//! The configuration file of `dedensd` (D24) and the request heads of its health listener (D222), reached through its
//! library (D181).

/// Reads `data`, UTF-8, as a configuration file of `dedensd`, its `${VAR}` taken from [`env`]; one that names a file
/// to read is read but not built (`dedensd::read_config`). A refusal is fine; a panic is a bug.
///
/// # Panics
///
/// On a bug in the reader.
pub fn read_config(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = dedensd::read_config(text, env);
}

/// Reads `data` as the request head a client sends `dedensd`'s health listener (`dedensd::read_probe`): it waits for
/// more only below the bound of 1 KiB, and answers HTTP/1.1, the connection closed, with a status of the set the
/// listener has and a `Content-Length` that is the body's (`GET`'s, which a `HEAD` answer leaves out).
///
/// # Panics
///
/// On a bug in the reader, or a response that is not one.
pub fn read_probe(data: &[u8]) {
    match dedensd::read_probe(data) {
        None => assert!(data.len() < 1024, "waits past the bound"),
        Some(response) => {
            let response = String::from_utf8(response).expect("a response in UTF-8");
            assert!(response.starts_with("HTTP/1.1 "), "{response}");
            assert!(response.contains("\r\nConnection: close\r\n"), "{response}");
            let status = response.get(9..12).expect("a status");
            assert!(
                ["200", "400", "404", "405", "414", "431", "505"].contains(&status),
                "{response}"
            );
            let (head, body) = response.split_once("\r\n\r\n").expect("an end of head");
            let length = head
                .split("\r\n")
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .expect("a Content-Length");
            // A 200 is `ok\n`, its length 3 though a `HEAD` leaves the body out; a refusal has none.
            let body_length = if status == "200" { 3 } else { 0 };
            assert_eq!(length, body_length.to_string(), "{response}");
            assert!(body.is_empty() || body == "ok\n", "{response}");
        }
    }
}

/// The environment: the variables of the example configuration (`apps/dedensd/src/config/mod.rs`), and a value of
/// each kind `${VAR}` treats apart, as its tests have them: plain, quoted, with YAML's comment, separators and line
/// breaks, empty.
fn env(name: &str) -> Option<String> {
    let value = match name {
        "COOKIE_SECRET" | "DIGITS" => "12345678901234567890123456789012",
        "OLD_COOKIE_SECRET" => "0123456789abcdef0123456789abcdef",
        "PORT" => "5353",
        "URL" => "tls://9.9.9.9#dns.quad9.net",
        "TEXT" => "a: b #c",
        "QUOTE" => "it's",
        "DOUBLE" => r#"say "hi"\"#,
        "HASH" => "#x",
        "TAB" => "a\tb",
        "NEL" => "a\u{85}b",
        "SEPARATOR" => "a\u{2028}b",
        "EMPTY" => "",
        "LINES" => "a\nb",
        "RETURN" => "a\rb: c",
        _ => return None,
    };
    Some(value.to_owned())
}
