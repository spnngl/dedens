//! Compares the answers `just kind-golden` asked of `CoreDNS` and of `dedensd` on a kind cluster (D229): the directory
//! named by the argument holds `coredns/` and `dedensd/`, a `.txt` per query as `testdata/kubernetes/golden.sh`
//! writes them. Prints each difference not in `KNOWN` and fails on one.

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use dedens_testkit::kubernetes::answers;
use dedens_testkit::kubernetes::golden::{Answer, Run, compare};

fn main() -> ExitCode {
    let Some(dir) = env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: kind_golden <directory of coredns/ and dedensd/>");
        return ExitCode::FAILURE;
    };
    let read = |server: &str| -> BTreeMap<String, Answer> {
        (answers(&dir.join(server)).into_iter())
            .map(|(stem, text)| (stem, Answer::read(&text)))
            .collect()
    };
    let (coredns, dedensd) = (read("coredns"), read("dedensd"));
    let wrong = compare(Run::Live, &coredns, &dedensd);
    for line in &wrong {
        println!("{line}");
    }
    println!("{} queries, {} wrong", coredns.len(), wrong.len());
    if wrong.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
