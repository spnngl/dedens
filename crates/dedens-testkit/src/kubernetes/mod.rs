//! What a kind cluster's API server and `CoreDNS` answered, captured by `just kind-capture` into
//! `testdata/kubernetes/<minor>/` (D220): the test data of the Kubernetes names (D221).
//!
//! A [`Request`] is one file of `api/`: the bytes of a response beside its request line and status. The `CoreDNS`
//! answers of `coredns/` are text, read by [`coredns`]; [`golden`] compares them with `dedensd`'s (D229).

pub mod golden;

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::path;

/// The Kubernetes minors captured, oldest first: the oldest and the newest upstream supported when D220 was recorded.
pub const MINORS: [&str; 2] = ["1.35", "1.37"];

/// One request of the API server and the response it got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The name of the capture: its file stem.
    pub name: String,
    /// The request line without the protocol: `GET /api/v1/services?limit=2`.
    pub request: String,
    /// The HTTP status.
    pub status: u16,
    /// The `Content-Type` of the response.
    pub content_type: String,
    /// What the capture says of itself, as a token it did not keep.
    pub note: Option<String>,
    /// The response, as received.
    pub body: Vec<u8>,
}

impl Request {
    /// The capture `name` of the minor `minor`.
    ///
    /// # Panics
    ///
    /// When the files cannot be read, or the `.txt` does not name its own file.
    #[must_use]
    #[track_caller]
    pub fn read(minor: &str, name: &str) -> Self {
        let dir = api(minor);
        let text = fs::read_to_string(dir.join(format!("{name}.txt"))).expect("a request file");
        let (mut file, mut request, mut status, mut content_type, mut note) =
            (None, None, None, None, None);
        for line in text.lines() {
            let (key, value) = line.split_once(": ").expect("a `key: value` line");
            let slot = match key {
                "file" => &mut file,
                "request" => &mut request,
                "status" => &mut status,
                "content-type" => &mut content_type,
                "note" => &mut note,
                other => unreachable!("{name}: the key `{other}`"),
            };
            assert!(
                slot.replace(value.to_owned()).is_none(),
                "{name}: `{key}` twice"
            );
        }
        assert_eq!(
            file.as_deref(),
            Some(format!("{name}.json").as_str()),
            "{name}: its own file"
        );
        Self {
            name: name.to_owned(),
            request: request.expect("a request line"),
            status: status.expect("a status").parse().expect("a number"),
            content_type: content_type.expect("a content type"),
            note,
            body: fs::read(dir.join(format!("{name}.json"))).expect("a response file"),
        }
    }

    /// Every capture of the minor `minor`, by name.
    ///
    /// # Panics
    ///
    /// When the directory cannot be read, or a file has no counterpart.
    #[must_use]
    #[track_caller]
    pub fn all(minor: &str) -> Vec<Self> {
        let mut names: Vec<String> = fs::read_dir(api(minor))
            .expect("the api directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("a UTF-8 name")
            })
            .filter_map(|file| file.strip_suffix(".txt").map(str::to_owned))
            .collect();
        names.sort();
        names
            .into_iter()
            .map(|name| Self::read(minor, &name))
            .collect()
    }

    /// The JSON values of the response, one for each line: a list or an error is one, a watch one for each event.
    ///
    /// # Panics
    ///
    /// When a line is not JSON.
    #[must_use]
    #[track_caller]
    pub fn values(&self) -> Vec<Value> {
        self.body
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).expect("a JSON line"))
            .collect()
    }
}

/// The `CoreDNS` captures of the minor `minor` as (file stem, text) by stem: each starts with the `dedens` command line
/// that asked, after `$ `. `Corefile` and `IMAGE` are not among them: [`corefile`] and [`image`] read them.
///
/// # Panics
///
/// When the directory cannot be read.
#[must_use]
#[track_caller]
pub fn coredns(minor: &str) -> Vec<(String, String)> {
    answers(&directory(minor, "coredns"))
}

/// The answers `dedens` wrote in `dir`, as (file stem, text) by stem: each `.txt` file, as [`coredns`] reads them
/// and `just kind-golden` writes them.
///
/// # Panics
///
/// When the directory cannot be read.
#[must_use]
#[track_caller]
pub fn answers(dir: &Path) -> Vec<(String, String)> {
    let mut answers: Vec<(String, String)> = fs::read_dir(dir)
        .expect("a directory of answers")
        .filter_map(|entry| {
            let file = entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a UTF-8 name");
            let stem = file.strip_suffix(".txt")?.to_owned();
            let text = fs::read_to_string(dir.join(&file)).expect("an answer");
            Some((stem, text))
        })
        .collect();
    answers.sort();
    answers
}

/// The Corefile `CoreDNS` ran with in the minor `minor`.
///
/// # Panics
///
/// When the file cannot be read.
#[must_use]
#[track_caller]
pub fn corefile(minor: &str) -> String {
    fs::read_to_string(directory(minor, "coredns").join("Corefile")).expect("a Corefile")
}

/// The `CoreDNS` image of the minor `minor`.
///
/// # Panics
///
/// When the file cannot be read.
#[must_use]
#[track_caller]
pub fn image(minor: &str) -> String {
    fs::read_to_string(directory(minor, "coredns").join("IMAGE"))
        .expect("an image")
        .trim_end()
        .to_owned()
}

fn api(minor: &str) -> PathBuf {
    directory(minor, "api")
}

fn directory(minor: &str, kind: &str) -> PathBuf {
    path(&format!("kubernetes/{minor}/{kind}"))
}
