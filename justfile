set shell := ["bash", "-euo", "pipefail", "-c"]

# The one pinned nightly: rustfmt (rustfmt.toml uses unstable options), `-Z` flags and RAPx. RAPx builds on rustc
# internals, so its version and this nightly move together: bump both by hand. Stable is pinned in
# rust-toolchain.toml.
nightly := "nightly-2026-11-17"
rapx_version := "0.7.75"
# Kani brings a nightly and CBMC of its own (`just kani-install`).
# renovate: datasource=crate depName=kani-verifier
kani_version := "0.68.0"
# renovate: datasource=github-tags depName=NLnetLabs/unbound extractVersion=^release-(?<version>.*)$
unbound_version := "1.26.3"
# Verus's release (D180), its own rustc and Z3 in it (`just verus-install`). vstd in Cargo.toml moves with it
# (`just vstd-sync`, which `fuzz-lock.yml` runs on Renovate's branches): `just verus` fails on any other.
# renovate: datasource=github-releases depName=verus-lang/verus extractVersion=^release/(?<version>\d+\.\d+\.\d+\.\d+\.[0-9a-f]+)$
verus_version := "0.2026.12.06.d8ac11a"
# The container engine of `bench-dnsperf`: `DEDENS_CONTAINER=podman just bench-dnsperf`.
# `DEDENS_ROUNDS=5` sets its rounds.
container := env("DEDENS_CONTAINER", "docker")
# The kind release of `kind-up` (D220) and the node image of each Kubernetes minor it captures: the oldest and the
# newest upstream supports, by digest, as that release's notes give them. They move together: bump them, then
# `just kind-capture-all`. `DEDENS_KIND` names another `kind` binary, which must be this release.
# renovate: datasource=github-releases depName=kubernetes-sigs/kind
kind_version := "v0.33.0"
kind_node_1_35 := "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"
kind_node_1_37 := "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
# The Kubernetes minors of testdata/kubernetes/, oldest first: `MINORS` of dedens-testkit's `kubernetes` module. Change both.
kubernetes_minors := "1.35 1.37"
kind := env("DEDENS_KIND", "kind")
kind_kubeconfig := "target/kind/kubeconfig"
# The nfpm image of `just packages` (D156).
nfpm := "docker.io/goreleaser/nfpm:v2.49.2@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61"

# List recipes.
default:
    @just --list

# Install the pinned stable (rust-toolchain.toml) and the pinned nightly's rustfmt and standard library sources
# (`just careful`).
toolchains:
    rustup toolchain install
    rustup toolchain install {{ nightly }} --profile minimal --component rustfmt,rust-src

# The gate of every change: format, spelling, unused dependencies, lint, docs, tests.
check: (rustfmt "--check") && kubernetes-minors
    taplo fmt --check
    typos
    cargo shear --locked --deny-warnings
    cargo shear --locked --deny-warnings fuzz
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
    cargo nextest run --workspace --all-features
    cargo test --workspace --all-features --doc
    cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
    cargo test --manifest-path fuzz/Cargo.toml --lib

# D223: dedens-kubernetes, its tests and the fuzz crate build and pass for every Kubernetes minor captured, as
# `.cargo/config.toml`'s `K8S_OPENAPI_ENABLED_VERSION` is the oldest only and k8s-openapi's types differ between minors.
# The library gets a target directory per minor, so none rebuilds k8s-openapi for the next; the fuzz crate, whose
# dependencies are many, its own as it is, rebuilding only k8s-openapi and what reads it. Part of `just check`.
[private]
kubernetes-minors:
    #!/usr/bin/env bash
    set -euo pipefail
    for minor in {{ kubernetes_minors }}; do
        export K8S_OPENAPI_ENABLED_VERSION="$minor"
        CARGO_TARGET_DIR="target/kubernetes-$minor" cargo check -p dedens-kubernetes --all-targets
        CARGO_TARGET_DIR="target/kubernetes-$minor" cargo test -p dedens-kubernetes
        cargo check --manifest-path fuzz/Cargo.toml --all-targets
    done

# Format Rust (pinned nightly rustfmt) and TOML.
fmt: rustfmt
    taplo fmt

# `cargo fmt` of the workspace and fuzz/ with the pinned nightly's rustfmt.
[private]
rustfmt *args:
    #!/usr/bin/env bash
    set -euo pipefail
    rustfmt="$(rustup which --toolchain {{ nightly }} rustfmt)"
    RUSTFMT="$rustfmt" cargo fmt --all {{ args }}
    RUSTFMT="$rustfmt" cargo fmt --manifest-path fuzz/Cargo.toml {{ args }}

# Every feature combination of every crate builds (cargo-hack).
hack:
    cargo hack check --workspace --all-targets --feature-powerset

# The workspace builds with its `rust-version` (cargo-hack installs that toolchain).
msrv:
    cargo hack check --workspace --all-targets --rust-version

# The workspace builds with the lowest versions its manifests allow; Cargo.lock is restored afterwards.
minimal-versions:
    #!/usr/bin/env bash
    set -euo pipefail
    backup=$(mktemp)
    cp Cargo.lock "$backup"
    trap 'mv "$backup" Cargo.lock' EXIT
    rustup run {{ nightly }} cargo update -Z direct-minimal-versions
    cargo check --workspace --all-targets --all-features

# Advisories, licenses, duplicate crates and sources (cargo-deny, deny.toml), or the checks named: just deny advisories
deny *checks:
    cargo deny check {{ checks }}
    cargo deny --manifest-path fuzz/Cargo.toml check {{ checks }}

# Benchmarks against other DNS libraries (D14): Rust ones with divan, then Go's miekg/dns, the codec of
# CoreDNS, when Go is installed. Unbound: `just bench-unbound`.
bench:
    cargo bench --workspace
    if command -v go >/dev/null; then cd crates/dedens-bench/go && go test -run '^$' -bench . -benchmem; fi

# Unbound's C codec on the inputs of `just bench` (D14). Builds the pinned release once in target/unbound: needs
# a C compiler, make, bison, flex and the OpenSSL and expat headers.
bench-unbound:
    #!/usr/bin/env bash
    set -euo pipefail
    out="$(pwd)/target/unbound"
    src="$out/release-{{ unbound_version }}"
    if [ ! -f "$src/.libs/libunbound.a" ]; then
        rm -rf "$src"
        git clone --quiet --depth 1 --branch "release-{{ unbound_version }}" https://github.com/NLnetLabs/unbound.git "$src"
        flags=(--disable-flto)
        if command -v brew >/dev/null; then flags+=("--with-ssl=$(brew --prefix openssl@3)"); fi
        if [ "$(uname)" = Darwin ]; then flags+=("--with-libexpat=$(xcrun --show-sdk-path)/usr"); fi
        (cd "$src" && ./configure "${flags[@]}" >/dev/null && make -j"$(getconf _NPROCESSORS_ONLN)" libunbound.la >/dev/null)
    fi
    # The libraries libunbound links, without libtool's -R run paths.
    libs=$(sed -n "s/^dependency_libs='\(.*\)'$/\1/p" "$src/libunbound.la" | sed 's/-R[^ ]*//g')
    cc -O2 -I"$src" -DBENCH_DIR="\"$(pwd)/crates/dedens-bench\"" crates/dedens-bench/unbound/bench.c \
        "$src/.libs/libunbound.a" $libs -o "$out/bench"
    cargo run --quiet --release -p dedens-bench --example zone > "$out/zone.txt"
    "$out/bench" "$out/zone.txt"

# dedensd under dnsperf on Linux (io_uring) in a container, the working tree against `base`, in `mode`: udp or tcp
# from the cache, forward or forward-tcp to a second dedensd without one, or two-sockets (the latency of a UDP port
# beside a flooded one): just bench-dnsperf HEAD~1 tcp. `DEDENS_PERF=1` profiles the working tree's server instead
# (D138), under perf: its report lands in target/profile/<mode>.txt; kernel names need `kernel.perf_event_paranoid` 1 and `kernel.kptr_restrict` 0 (run.sh).
# The git directory is mounted at its own path too, as a worktree's `.git` names it.
bench-dnsperf base="HEAD" mode="udp":
    mkdir -p target/profile
    git="$(git rev-parse --path-format=absolute --git-common-dir)" && {{ container }} run --rm --security-opt seccomp=unconfined --security-opt label=disable -e DEDENS_BACK_CPU -e DEDENS_LOAD_CPUS -e DEDENS_ROUNDS -e DEDENS_PERF -v "$(pwd):/src:ro" -v "$git:$git:ro" -v "$(pwd)/target/profile:/profile" -v dedens-dnsperf-cargo:/usr/local/cargo/registry \
        -v dedens-dnsperf-target:/target rust:1 bash /src/crates/dedens-bench/dnsperf/run.sh {{ base }} {{ mode }}

# dedensd against TelltaleDNS, Unbound and CoreDNS on Linux, each in its own container on `cores` cores, all
# forwarding to one Knot DNS (the recurse modes: dedensd and Unbound resolving from the root of a mini Internet of
# Knot authorities, D201; the authoritative modes: dedensd, Knot and NSD serving a root zone and a 100 000-record one,
# D213, on a Mac too), under dnsperf, in `mode` (udp, tcp, dot, forward, forward-tcp, miss, dnssec, blocked, recurse,
# recurse-dnssec, authoritative, authoritative-dnssec, crosscheck): just bench-compare udp 3. Its knobs, its checks and what makes a run void: the header of compare.sh.
# The harness's unit tests run first, outside the gate.
bench-compare mode cores="1":
    cd crates/dedens-bench/dnsperf/compare && python3 -m unittest -q tests
    DEDENS_CONTAINER={{ container }} bash crates/dedens-bench/dnsperf/compare.sh {{ mode }} {{ cores }}

# On a Linux host, as root for cpusets (`sudo env DEDENS_CONTAINER=podman just bench-kubernetes`); about an hour.
# The server on cores 0 to cores-1, dnsperf on the others, the kind node on the last (DEDENS_KIND_CPUS). The
# cluster is deleted on a failure too. Outside the gate, as the unit tests of the harness it runs first.
# dedensd against CoreDNS serving the cluster domain of a kind cluster of 0, 10 000 and 50 000 Services (D230).
bench-kubernetes cores="2":
    #!/usr/bin/env bash
    set -euo pipefail
    (cd crates/dedens-bench/dnsperf/kubernetes && python3 -m unittest -q tests)
    {{ just_executable() }} kind-up 1.37
    trap '{{ just_executable() }} kind-down' EXIT
    export DEDENS_KIND_CPUS="${DEDENS_KIND_CPUS:-$(($(nproc) - 1))}"
    {{ container }} update --cpuset-cpus "$DEDENS_KIND_CPUS" dedens-control-plane > /dev/null
    DEDENS_CONTAINER={{ container }} bash crates/dedens-bench/dnsperf/compare.sh kubernetes {{ cores }}
# Where a bench spends its time (D138): the bench target `bench` (`server`, `cache`, ...) built with symbols (the
# bench profile keeps line tables), run under samply with divan's `filter`, a substring of the path (`just profile
# server hit::`), sampled, never instrumented, five seconds a function (`DIVAN_MIN_TIME`). Writes target/profile/<bench>[-<filter>].json.gz and says how to open it. Local, on macOS
# or Linux. dedensd under load on Linux: `DEDENS_PERF=1 just bench-dnsperf`.
profile bench filter="":
    #!/usr/bin/env bash
    set -euo pipefail
    if ! command -v samply >/dev/null; then
        echo "samply is missing: cargo install --locked samply" >&2
        exit 1
    fi
    exe="$(cargo bench --bench "{{ bench }}" --no-run 2>&1 | tee /dev/stderr | sed -n 's/^ *Executable .* (\(.*\))$/\1/p')"
    if [ -z "$exe" ] || [ "$(printf '%s\n' "$exe" | wc -l)" -ne 1 ]; then
        echo "profile: '{{ bench }}' is not the name of exactly one bench target" >&2
        exit 1
    fi
    filter="{{ filter }}"
    # Divan stops at 100 samples, about a second of samples for a hit: ask for five seconds a function.
    export DIVAN_MIN_TIME="${DIVAN_MIN_TIME:-5}"
    mkdir -p target/profile
    out="target/profile/{{ bench }}${filter:+-${filter//[^[:alnum:]]/-}}.json.gz"
    samply record --save-only --output "$out" -- "$exe" --bench ${filter:+"$filter"}
    echo "profile written: open it with 'samply load $out'"

# Line and region coverage of the tests (cargo-llvm-cov) under nextest, as the gate runs them (D178): a summary,
# not a gate. Doctests are not counted.
cov:
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned stable's own cargo and rustc first: the llvm-tools component belongs to that toolchain.
    rustc="$(rustup which rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    cargo llvm-cov nextest --workspace --all-features --summary-only

# Mutation testing (cargo-mutants, settings in .cargo/mutants.toml, needs cargo-nextest), outside the gate. `args`
# go to cargo-mutants: `just mutants -p dedens-net`; add `--iterate` to test only what the last run did not catch.
# Tests the committed HEAD in its own worktree, target/mutants/tree, one run at a time: `--in-place` edits files,
# and a killed run can leave a mutant applied, so the tree is reset first. Builds in target/mutants/target, results in
# target/mutants/mutants.out.
[positional-arguments]
mutants *args:
    #!/usr/bin/env bash
    set -euo pipefail
    out="$(pwd)/target/mutants"
    tree="$out/tree"
    mkdir -p "$out"
    if ! mkdir "$out/lock" 2>/dev/null; then
        echo "another run holds $out/lock: wait for it, or remove the lock if none runs" >&2
        exit 1
    fi
    trap 'rmdir "$out/lock"' EXIT
    head="$(git rev-parse HEAD)"
    git worktree prune
    if [[ -e "$tree/.git" ]]; then
        git -C "$tree" checkout --quiet --force --detach "$head"
    else
        git worktree add --quiet --detach "$tree" "$head"
    fi
    cd "$tree"
    CARGO_TARGET_DIR="$out/target" cargo mutants --in-place --timeout 240 --output "$out" "$@"

# Mutation testing of the code changed since the branch left `base` (`--in-diff`): minutes, where `just mutants`
# takes hours. `args` as for `just mutants`: just mutants-diff origin/main --iterate
[positional-arguments]
mutants-diff base="origin/main" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    shift
    mkdir -p target/mutants
    git diff "{{ base }}...HEAD" > target/mutants/branch.diff
    {{ just_executable() }} mutants --in-diff "$(pwd)/target/mutants/branch.diff" "$@"

# The exclusions of .cargo/mutants.toml that match no mutant or file (D168), each listed, failing if any. Mutants are
# listed without the configuration, with no build, and without colours, which CI's `CARGO_TERM_COLOR=always` would
# put in the names. Perl matches the names: `--re` keeps every field deletion. The list is taken first, so a failing
# cargo-mutants stops the recipe rather than leaving every pattern unmatched. A branch of a group of alternatives
# (one holding no group, not repeated) is tried in its place too: a pattern still matching by its other branches would
# hide it.
mutants-stale:
    #!/usr/bin/env bash
    set -euo pipefail
    patterns="$(taplo get -f .cargo/mutants.toml exclude_re)"
    globs="$(taplo get -f .cargo/mutants.toml exclude_globs)"
    names="$(cargo mutants --list --no-config --colors=never)"
    stale=0
    printf '%s\n' "$names" | perl -e '
        chomp(my @names = <STDIN>);
        my $stale = 0;
        for my $re (split /\n/, shift) {
            my @hits = grep { /$re/ } @names;
            if (!@hits) {
                print "exclude_re matches no mutant: \x27$re\x27\n";
                $stale = 1;
                next;
            }
            while ($re =~ /(?<!\\)\(((?:[^\\()]|\\.)*)\)(?![?*+{])/g) {
                my ($before, $after, $group) = (substr($re, 0, $-[0]), substr($re, $+[0]), $1);
                for my $branch (split /(?<!\\)\|/, $group, -1) {
                    next if $branch eq $group || grep { /$before(?:$branch)$after/ } @hits;
                    print "exclude_re branch matches no mutant: \x27$branch\x27 of \x27$re\x27\n";
                    $stale = 1;
                }
            }
        }
        exit $stale;
    ' "$patterns" || stale=1
    while IFS= read -r glob; do
        found="$(cargo mutants --list-files --no-config --colors=never --file="$glob")"
        if [[ -z "$found" ]]; then
            echo "exclude_globs matches no file: '$glob'"
            stale=1
        fi
    done <<< "$globs"
    exit "$stale"

# Loom's model of dedensd's reload wake-up and query flights (D135): lints the code the cfg adds, then tries every
# interleaving up to four preemptions. Its own target dir: the cfg rebuilds the dependencies. Outside `just check`.
loom:
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTFLAGS="--cfg dedens_loom" CARGO_TARGET_DIR=target/loom
    cargo clippy -p dedensd --lib --profile test -- -D warnings
    cargo test -p dedensd --profile loom --lib loom_tests::

# The workspace's tests on a standard library built with its debug assertions and UB checks (cargo-careful, pinned
# nightly, D144), under a sanitizer when given: just careful address (Linux: cargo-careful's sanitized builds fail to
# link on macOS); one package's alone when named: just careful address dedens-net. Own target dir. Outside
# `just check`.
careful sanitizer="" package="":
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned nightly's own cargo and rustc first: cargo-careful builds the standard library with them.
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH" CARGO_TARGET_DIR=target/careful
    # No leak check: a leak is no memory error, and the `LazyLock`s and threads still alive at exit would report.
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}"
    cargo careful test {{ if sanitizer == "" { "" } else { "-Zcareful-sanitizer=" + sanitizer } }} {{ if package == "" { "--workspace" } else { "-p " + package } }} --all-features

# cargo on a musl target (D151), natively in a `rust:alpine` container of the host's architecture, with no cross
# toolchain: `target` is that architecture's `<arch>-unknown-linux-musl`, `cmd` the cargo arguments, the tests by
# default. The root test: just musl x86_64-unknown-linux-musl test -p dedensd --test tests -- --ignored privileges::.
# The image is the one of rust-toolchain.toml (its components stay out: rustup would download them on each run); lld
# is Alpine's own (`lld-cc`), git and procps-ng (BusyBox's `ps` has no `-p`) are for the repository and
# `listeners::tcp_frames` tests.
# Unconfined seccomp, for io_uring, which the host's `kernel.io_uring_disabled` must allow. A linked worktree's `.git`
# points outside the mount, so the repository tests need a clone.
# Volumes, dedens-musl-registry and dedens-musl-<arch>, keep the registry and the build between runs;
# DEDENS_MUSL_REGISTRY and DEDENS_MUSL_TARGET, when set, name host directories instead (CI caches them).
# DEDENS_PRIVILEGES_REQUIRED, when set, passes in: a root test that would skip fails.
musl target *cmd="test --workspace --all-features":
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "{{ target }}" != "{{ arch() }}-unknown-linux-musl" ]]; then
        echo "musl: a container runs the host's architecture: use {{ arch() }}-unknown-linux-musl" >&2
        exit 1
    fi
    channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
    {{ container }} run --rm --security-opt seccomp=unconfined --security-opt label=disable -v "$(pwd):/src:ro" -w /src \
        -v "${DEDENS_MUSL_REGISTRY:-dedens-musl-registry}:/usr/local/cargo/registry" \
        -v "${DEDENS_MUSL_TARGET:-dedens-musl-{{ arch() }}}:/target" \
        -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_TARGET={{ target }} -e "RUSTUP_TOOLCHAIN=$channel" -e DEDENS_PRIVILEGES_REQUIRED "rust:$channel-alpine" \
        sh -c 'apk add --quiet --no-cache git lld procps-ng && git config --global --add safe.directory /src && exec cargo "$@"' cargo {{ cmd }}

# The release binaries of this machine's architecture, `dedensd` and `dedens` in `dist/` with their notices (D153,
# D158): the Containerfile's `binaries` stage, built twice from scratch and the two compared; a path of the build in a
# binary fails too.
release:
    #!/usr/bin/env bash
    set -euo pipefail
    rm -rf dist
    mkdir -p dist/1 dist/2
    for n in 1 2; do
        {{ container }} build -f Containerfile --no-cache --target binaries -t "localhost/dedens-binaries:$n" .
        id="$({{ container }} create "localhost/dedens-binaries:$n" /dedensd)"
        for file in dedensd dedens THIRD-PARTY-dedensd.txt THIRD-PARTY-dedens.txt; do
            {{ container }} cp "$id:/$file" "dist/$n/$file"
        done
        {{ container }} rm "$id" >/dev/null
    done
    diff -r dist/1 dist/2
    if grep -aF -e "$(pwd)" -e /src/apps -e /src/crates -e /usr/local/cargo -e /usr/local/rustup dist/1/dedensd dist/1/dedens; then
        echo "release: a path of the build is in a binary" >&2
        exit 1
    fi
    mv dist/1/* dist/
    rm -r dist/1 dist/2
    sha256sum dist/* 2>/dev/null || shasum -a 256 dist/*

# The deb and rpm packages of dedens and dedensd, from the binaries `just release` left in dist/ (D156)
packages:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ arch() }}" in x86_64) goarch=amd64 ;; aarch64) goarch=arm64 ;; esac
    version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
    # The commit's time, for every file's and the changelog's: the same commit makes the same packages.
    epoch="$(git log -1 --format=%ct)"
    trap 'rm -rf dist/changelog.yaml dist/packages dist/man' EXIT
    mkdir dist/packages dist/man
    # Compressed as Debian's policy asks; `-n`: no name or time in the header.
    for page in deploy/packages/man/*; do gzip -9n < "$page" > "dist/man/${page##*/}.gz"; done
    printf -- '- semver: %s-1\n  date: %s\n  packager: Lola Delannoy <lola.2lannoy@gmail.com>\n  deb:\n    urgency: medium\n    distributions: [unstable]\n  changes:\n    - note: %s\n' \
        "$version" "$(git log -1 --format=%cI)" "https://github.com/spnngl/dedens/releases/tag/v$version" > dist/changelog.yaml
    # The packages owned by the caller: rootless Podman maps only the caller's own id through. nfpm writes to
    # dist/packages only: the binaries and the sources are read-only to it.
    user="--user=$(id -u):$(id -g)"
    if [[ "{{ container }}" == podman ]]; then user=--userns=keep-id; fi
    for package in dedens dedensd; do
        for packager in deb rpm; do
            {{ container }} run --rm "$user" -v "$PWD:/src:ro" -v "$PWD/dist/packages:/out" -w /src -e "ARCH=$goarch" \
                -e "VERSION=$version" -e "SOURCE_DATE_EPOCH=$epoch" {{ nfpm }} \
                package --config "deploy/packages/$package.yaml" --packager "$packager" --target /out/
        done
    done
    mv dist/packages/* dist/

# The man pages in deploy/packages/man/, written again from the command lines (D158).
man:
    DEDENS_WRITE_MAN=1 cargo test -p dedens -p dedensd --lib the_man_page

# The dedensd image, `localhost/dedensd`, for this machine's architecture (D153): just image && docker run --rm -p 5353:53/udp
# localhost/dedensd
image:
    {{ container }} build -f Containerfile -t localhost/dedensd .

# The directories, from fuzz/, every fuzz target starts from: all of testdata/, whatever format the target reads,
# with the seeds `fuzz-seeds` writes out.
fuzz_seeds := "../testdata/proto ../testdata/zones ../testdata/dnssec ../testdata/odoh ../testdata/dnscrypt ../testdata/doh ../testdata/plugins ../testdata/rdap ../testdata/health ../testdata/tls target/seeds/coap target/seeds/command_lines target/seeds/stamps target/seeds/configs target/seeds/roots target/seeds/recursion target/seeds/journal target/seeds/transfer target/seeds/update target/seeds/kubernetes"

# The CoAP datagrams of testdata/coap, kept there as hex lines, one to a file in fuzz/target/seeds/coap; the command
# lines of fuzz/seeds/command_lines.txt, NUL between two arguments, in fuzz/target/seeds/command_lines; the stamps
# of fuzz/seeds/stamps.txt, one to a file in fuzz/target/seeds/stamps; dedensd's configurations, the image's, the
# packages', those of fuzz/seeds/dnscrypt.yaml and odoh.yaml and the examples of its config module (example.yaml,
# example2.yaml, example3.yaml), in fuzz/target/seeds/configs (D181); the root's DS records, the root hints, the
# test copy of the TLD list (D126), ICANN's CA bundle (D127) and the root key rollover states of
# fuzz/seeds/root-5011.state and root-5011-revoked.state (D200) in fuzz/target/seeds/roots; the responses of the captured resolutions of
# testdata/recursion and testdata/recursion/minimised (D188), kept there in base64, one to a file in
# fuzz/target/seeds/recursion; the journal file of fuzz/seeds/example.journal (D207) in fuzz/target/seeds/journal; the
# zone transfers and NOTIFY exchanges (D217) over TCP of testdata/authoritative/recordings, each message behind its
# length in two octets, but the unsigned root's (D210), one to a file in fuzz/target/seeds/transfer, and the request
# of each alone, over any transport, beside it (D214); the first request of each UPDATE recording there (D216), one to a file in
# fuzz/target/seeds/update; the lists of Services, EndpointSlices and Namespaces of testdata/kubernetes/<minor>/api
# (D223) and their watches' events (D231), each minor's in fuzz/target/seeds/kubernetes.
# `seeds()` of fuzz/src/smoke.rs reads the same.
[private]
fuzz-seeds:
    #!/usr/bin/env bash
    set -euo pipefail
    rm -rf fuzz/target/seeds/coap fuzz/target/seeds/command_lines fuzz/target/seeds/stamps fuzz/target/seeds/configs fuzz/target/seeds/roots fuzz/target/seeds/recursion fuzz/target/seeds/journal fuzz/target/seeds/transfer fuzz/target/seeds/update fuzz/target/seeds/kubernetes
    mkdir -p fuzz/target/seeds/coap fuzz/target/seeds/command_lines fuzz/target/seeds/stamps fuzz/target/seeds/configs fuzz/target/seeds/roots fuzz/target/seeds/recursion fuzz/target/seeds/journal fuzz/target/seeds/transfer fuzz/target/seeds/update fuzz/target/seeds/kubernetes
    cp fuzz/seeds/example.journal fuzz/target/seeds/journal/
    for minor in {{ kubernetes_minors }}; do
        for name in endpointslices endpointslices-db namespaces services services-watch endpointslices-watch \
            namespaces-watch churn-endpointslices-watch; do
            cp "testdata/kubernetes/$minor/api/$name.json" "fuzz/target/seeds/kubernetes/$minor-$name.json"
        done
    done
    cp crates/dedens-dnssec/src/root.ds crates/dedens-roots/src/named.root crates/dedens-roots/tests/data/tlds.json \
        crates/dedens-dnssec/src/icannbundle.pem fuzz/seeds/root-5011.state fuzz/seeds/root-5011-revoked.state \
        fuzz/target/seeds/roots/
    perl -ne 'next if /^#/; my $hex = (split)[2]; open my $out, ">", "fuzz/target/seeds/coap/$." or die; print $out pack "H*", $hex' testdata/coap/*.txt
    perl -ne 'next if /^#/; chomp; open my $out, ">", "fuzz/target/seeds/command_lines/$." or die; print $out join "\0", split / /, $_, -1' fuzz/seeds/command_lines.txt
    perl -ne 'next if /^#/; chomp; open my $out, ">", "fuzz/target/seeds/stamps/$." or die; print $out $_' fuzz/seeds/stamps.txt
    perl -MMIME::Base64 -ne 'my $seed = $b64 ? $_ : /^\s*response: ([^>\s]\S*)$/ ? $1 : undef; if (defined $seed) { open my $out, ">", "fuzz/target/seeds/recursion/" . ++$n or die; print $out decode_base64($seed) } $b64 = /^\s*response: >-$/' testdata/recursion/*.yaml testdata/recursion/minimised/*.yaml
    perl -MMIME::Base64 -ne '
        if ($ARGV ne $file) { $file = $ARGV; ($id = $ARGV) =~ s{.*/|\.yaml$}{}g; undef $out }
        next if $id eq "axfr-root";
        $tcp = $1 eq "tcp" if /^\s*transport: (\w+)$/;
        $client = $1 eq "client" if /^\s*from: (\w+)$/;
        my $seed = $b64 ? $_ : /^\s*message: ([^>\s]\S*)$/ ? $1 : undef;
        $b64 = /^\s*message: >-$/;
        if (defined $seed && $client && !-e "fuzz/target/seeds/transfer/$id-request") {
            open my $request, ">", "fuzz/target/seeds/transfer/$id-request" or die;
            print $request decode_base64($seed)
        }
        if (defined $seed && $tcp) {
            my $wire = decode_base64($seed);
            open $out, ">", "fuzz/target/seeds/transfer/$id" or die unless $out;
            print $out pack("n", length $wire), $wire
        }' testdata/authoritative/recordings/axfr-*.yaml testdata/authoritative/recordings/ixfr-*.yaml \
        testdata/authoritative/recordings/notify-*.yaml
    perl -MMIME::Base64 -ne '
        if ($ARGV ne $file) { $file = $ARGV; ($id = $ARGV) =~ s{.*/|\.yaml$}{}g; $done = 0 }
        $client = $1 eq "client" if /^\s*from: (\w+)$/;
        my $seed = $b64 ? $_ : /^\s*message: ([^>\s]\S*)$/ ? $1 : undef;
        $b64 = /^\s*message: >-$/;
        if (defined $seed && $client && !$done) {
            open my $out, ">", "fuzz/target/seeds/update/$id" or die;
            print $out decode_base64($seed);
            $done = 1
        }' testdata/authoritative/recordings/update-*.yaml
    cp deploy/dedensd.yaml fuzz/target/seeds/configs/dedensd.yaml
    cp deploy/packages/dedensd.conf.yaml fuzz/target/seeds/configs/dedensd.conf.yaml
    cp fuzz/seeds/dnscrypt.yaml fuzz/target/seeds/configs/dnscrypt.yaml
    cp fuzz/seeds/odoh.yaml fuzz/target/seeds/configs/odoh.yaml
    perl -ne 'last unless s{^//! ?}{}; if (/^```yaml$/) { open $out, ">", "fuzz/target/seeds/configs/example" . (++$n > 1 ? $n : "") . ".yaml" or die; next } undef $out if /^```$/; print $out $_ if $out' apps/dedensd/src/config/mod.rs

# Fuzz one target with libFuzzer (pinned nightly, cargo-fuzz), starting from the captured data, for five
# minutes by default, in `fork` processes when given: just fuzz decode_message 60 4
fuzz target="decode_message" seconds="300" fork="0": fuzz-seeds
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned nightly's own cargo and rustc first: cargo-fuzz needs `-Z` flags, and rustup proxies would pick
    # the stable of rust-toolchain.toml.
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    # The host's target, named: cargo-fuzz defaults to the one it was built for, musl for a cargo-binstall download,
    # where AddressSanitizer cannot link (D141).
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    # The first corpus directory is the one libFuzzer writes to; the captured data only seeds it.
    mkdir -p "corpus/{{ target }}"
    # A target with a token dictionary in dicts/ gets it.
    dict=""
    if [[ -f "dicts/{{ target }}.dict" ]]; then dict="-dict=dicts/{{ target }}.dict"; fi
    cargo fuzz run --target "$host" {{ target }} "corpus/{{ target }}" {{ fuzz_seeds }} -- -max_total_time={{ seconds }} -fork={{ fork }} $dict

# Shrink a target's corpus to the inputs that add coverage (libFuzzer's `-merge=1`).
fuzz-cmin target:
    #!/usr/bin/env bash
    set -euo pipefail
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    cargo fuzz cmin --target "$host" {{ target }} "corpus/{{ target }}"

# Every fuzz target for `seconds` each, in turn (the scheduled CI job runs them in parallel, D141).
fuzz-all seconds="60": fuzz-seeds
    #!/usr/bin/env bash
    set -euo pipefail
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    for target in $(cargo fuzz list); do
        mkdir -p "corpus/$target"
        dict=""
        if [[ -f "dicts/$target.dict" ]]; then dict="-dict=dicts/$target.dict"; fi
        cargo fuzz run --target "$host" "$target" "corpus/$target" {{ fuzz_seeds }} -- -max_total_time={{ seconds }} $dict
    done

# Every simulation scenario under `runs` random seeds (D133), or those of one family, a module of
# crates/dedens-sim/tests: just sim 100 dnssec (an unknown family fails, not runs nothing). A failure prints its
# `DEDENS_SIM_SEED=<n>`.
sim runs="100" family="":
    DEDENS_SIM_RUNS={{ runs }} cargo test -p dedens-sim --test tests -- {{ if family == "" { "" } else if family =~ "^(util|tests)$" { error("`" + family + "` is a module of crates/dedens-sim/tests, not a simulation family") } else if path_exists("crates/dedens-sim/tests/" + family + ".rs") == "true" { family + "::" } else { error("no simulation family `" + family + "` in crates/dedens-sim/tests") } }}

# The wall time of each simulation family run alone, then of them all, as `just check` runs them (the workspace's
# debug build with every feature, the fixed seeds): over D133's budgets, 2 s a family and 12 s the crate (D202), it says
# so and fails. Outside the gate, as the time is the machine's (D164). `DEDENS_SIM_TIME_SCALE`, a positive decimal
# (1 when unset), multiplies both budgets for a slower machine (D167; GitHub's runners' scale: D172).
sim-time:
    #!/usr/bin/env bash
    set -euo pipefail
    unset DEDENS_SIM_SEED DEDENS_SIM_RUNS
    scale="${DEDENS_SIM_TIME_SCALE-1}"
    if ! [[ "$scale" =~ ^[0-9]*\.?[0-9]+$ ]] || ! awk -v s="$scale" 'BEGIN { exit !(s > 0) }'; then
        echo "DEDENS_SIM_TIME_SCALE must be a positive decimal, not '$scale'" >&2
        exit 2
    fi
    family_budget="$(awk -v s="$scale" 'BEGIN { print 2 * s }')"
    crate_budget="$(awk -v s="$scale" 'BEGIN { print 12 * s }')"
    # The gate's build, so the artifacts of `just check` serve: features unify over the workspace.
    exe="$(cargo test --workspace --all-features --no-run --test tests --message-format=json \
        | jq -r 'select(.reason == "compiler-artifact" and .target.kind == ["test"]
            and (.manifest_path | endswith("/crates/dedens-sim/Cargo.toml"))) | .executable')"
    [[ -n "$exe" ]] || { echo "no dedens-sim tests binary" >&2; exit 1; }
    # The first run of a new binary pays macOS's check of it, 0.5 s and more, which no family should.
    "$exe" --list > /dev/null
    log="$(mktemp)"
    trap 'rm -f "$log"' EXIT
    # Bash's `time` prints a carried millisecond as `:` (2.9996 s as `2.:00`), which awk then compares as text.
    [[ -n "${EPOCHREALTIME-}" ]] || { echo "sim-time needs bash 5 for EPOCHREALTIME" >&2; exit 2; }
    over=0
    # Times the tests the filter `$3` selects, all without one, against `$2` seconds; a failure prints their output.
    measure() {
        local name="$1" budget="$2" start="$EPOCHREALTIME" took
        if ! "$exe" ${3:+"$3"} > "$log" 2>&1; then
            cat "$log"
            exit 1
        fi
        took="$(awk -v start="$start" -v end="$EPOCHREALTIME" 'BEGIN { printf "%.3f", end - start }')"
        if awk -v took="$took" -v budget="$budget" 'BEGIN { exit !(took > budget) }'; then
            printf '%-10s %7s s  over %s s\n' "$name" "$took" "$budget"
            over=1
        else
            printf '%-10s %7s s\n' "$name" "$took"
        fi
    }
    for family in $(sed -n 's/^mod \([a-z0-9_]*\);$/\1/p' crates/dedens-sim/tests/tests.rs | grep -vx util); do
        measure "$family" "$family_budget" "$family::"
    done
    measure crate "$crate_budget"
    exit "$over"

# Replay the captured responses plus truncated and bit-flipped variants on stable (part of `just check`).
fuzz-smoke:
    cargo test --manifest-path fuzz/Cargo.toml --lib

# Capture fresh responses from public servers into the directory `dir`: the queries of its capture.yaml, or
# those with the ids given.
[private]
capture-to dir *ids:
    cargo run -p dedens -- -f {{ dir }}/capture.yaml --save-wire {{ dir }} {{ prepend("--only=", ids) }}

# Capture fresh responses into testdata/proto/: the queries of its capture.yaml, or those
# with the ids given.
capture *ids: (capture-to "testdata/proto" ids)

# Capture the DNSSEC set of testdata/dnssec/ anew: every query of its capture.yaml, and
# `captured_at`, the Unix time of the run's end (signatures made on demand start at the time of the query). The
# directory is replaced only when every query succeeded: new bytes, same coverage.
capture-dnssec:
    #!/usr/bin/env bash
    set -euo pipefail
    dir=testdata/dnssec
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp "$dir/capture.yaml" "$tmp/"
    {{ just_executable() }} capture-to "$tmp"
    date +%s > "$tmp/captured_at"
    rm -f "$dir"/*.bin
    cp "$tmp"/*.bin "$tmp/captured_at" "$dir/"

# Capture the resolutions of testdata/recursion/ anew (D188): every case of the capture tool, or those with the ids
# given, each resolved from the root servers. The files are replaced only when every resolution succeeded.
capture-recursion *ids:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cargo run -q -p dedens-testkit --features recursion --example capture_recursion -- "$tmp" {{ ids }}
    mkdir -p testdata/recursion
    cp "$tmp"/*.yaml testdata/recursion/

# The days left before the earliest RRSIG of the captures of testdata/recursion/ ends (D188, D197), each capture's
# too: no test fails when it does, each validates at its capture's time, but past it a recapture is due.
captures-expiry:
    cargo run -q -p dedens-testkit --features recursion --example signature_expiry

# Capture the signed sets anew (D197): the resolutions of testdata/recursion/ and the DNSSEC set of testdata/dnssec/,
# validated at their `captured_at`. The snapshots and the numbers the tests pin may move: run `just check`, read the
# diff, and accept by `INSTA_UPDATE=always`.
recapture-signed: capture-recursion capture-dnssec

# Capture the minimised resolutions of testdata/recursion/minimised/ anew (D198): every case of the capture tool,
# or those with the ids given, each run by the resolver from the root servers. The files are replaced only when
# every one succeeded.
capture-minimisation *ids:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cargo run -q -p dedens-resolver --example capture_minimisation -- "$tmp" {{ ids }}
    mkdir -p testdata/recursion/minimised
    cp "$tmp"/*.yaml testdata/recursion/minimised/

# Build the images of the authoritative captures (D203): Knot with kdig, knsupdate and faketime, and NSD.
authoritative-images:
    {{ container }} build -f testdata/authoritative/Containerfile --target knot -t dedens-captures-knot:3.6.2 testdata/authoritative
    {{ container }} build -f testdata/authoritative/Containerfile --target nsd -t dedens-captures-nsd:4.15.4 testdata/authoritative

# Capture testdata/authoritative/ anew (D203): the root zone and zonetransfer.me transferred from public servers, the
# answers of Knot and NSD on every zone of the tests, and the exchanges of Knot's tools with Knot, among them the IXFR
# between two serials of the root, and a signed AXFR of several messages. Each file is replaced when its capture
# succeeded. Needs the images of `authoritative-images`.
capture-authoritative *stages="sources answers exchanges root-ixfr signed-stream":
    cargo run -q -p dedens-testkit --features authoritative --example capture_authoritative -- testdata/authoritative {{ stages }}

# Sign testdata/zones/nsec3_source.zone with Knot (ECDSA P-256, NSEC3 with 0 iterations, no salt, opt-out, time pinned,
# new keys each run) into testdata/authoritative/zones/nsec3_signed.zone and capture both servers' answers on it (D209).
# Run once: the files are frozen, the tests of `dedens-zone` hold the validator to them. Needs the images of
# `authoritative-images`.
capture-signed:
    cargo run -q -p dedens-testkit --features authoritative --example capture_authoritative -- \
        testdata/authoritative signed

# Dynamic UPDATE (D216): Knot's knsupdate, signed, against `dedensd` serving zonetransfer.me on the loopback; an add,
# a prerequisite not met (YXDOMAIN), an unsigned update (REFUSED), a delete, each checked by kdig, then a restart that
# keeps the serial. Outside the gate: needs Knot's tools (knsupdate, kdig) and openssl.
update-interop port="53999":
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    pid=
    trap 'if [ -n "$pid" ]; then kill "$pid"; wait "$pid" || true; fi; rm -rf "$tmp"' EXIT
    cargo build -q -p dedensd
    secret="$(openssl rand -base64 32)"
    printf '%s' "$secret" > "$tmp/key"
    chmod 600 "$tmp/key"
    printf '%s\n' "listen: ['127.0.0.1:{{ port }}']" "state_dir: '$tmp/state'" \
        "keys: [{name: update-key, algorithm: hmac-sha256, secret_file: '$tmp/key'}]" \
        "pipeline: [zones]" "stages:" "  zones:" "    type: authoritative" "    zones:" \
        "      - {name: zonetransfer.me, file: '$PWD/testdata/authoritative/zones/zonetransfer.me.zone', update: [{networks: ['127.0.0.1/32'], key: update-key}]}" \
        > "$tmp/dedensd.yaml"
    start() { target/debug/dedensd --config "$tmp/dedensd.yaml" 2>> "$tmp/log" & pid=$!; sleep 1; }
    stop() { kill "$pid"; wait "$pid" || true; pid=; }
    ask() { kdig @127.0.0.1 -p {{ port }} +short "$@"; }
    update() { printf 'server 127.0.0.1 {{ port }}\nzone zonetransfer.me.\n%s\nsend\n' "$1" | knsupdate "${@:2}" 2>&1; }
    fails() { out="$(update "${@:2}" || true)"; grep -q "$1" <<< "$out" || { echo "not $1: $out"; return 1; }; }
    signed=(-y "hmac-sha256:update-key:$secret")
    name=dedens-new.zonetransfer.me.
    start
    before="$(ask zonetransfer.me. SOA | cut -d' ' -f3)"
    update "update add $name 300 A 192.0.2.1" "${signed[@]}"
    test "$(ask $name A)" = 192.0.2.1
    test "$(ask zonetransfer.me. SOA | cut -d' ' -f3)" = "$((before + 1))"
    fails YXDOMAIN "prereq nxdomain $name"$'\n'"update add $name 300 A 192.0.2.2" "${signed[@]}"
    fails REFUSED "update add $name 300 A 192.0.2.3"
    test "$(ask $name A)" = 192.0.2.1
    stop
    start
    test "$(ask zonetransfer.me. SOA | cut -d' ' -f3)" = "$((before + 1))"
    update "update delete $name A" "${signed[@]}"
    test -z "$(ask $name A)"
    test "$(ask zonetransfer.me. SOA | cut -d' ' -f3)" = "$((before + 2))"
    echo "knsupdate and dedensd agree: serial $before -> $((before + 2))"

# Capture the root's DNSKEY RRset through the KSK-2010 to KSK-2017 rollover (D200) into testdata/dnssec/rollover-*.zone:
# the DNSKEY and RRSIG DNSKEY lines of the root zone IANA served at each moment, from the Internet Archive's copies
# of https://www.internic.net/domain/root.zone, one file per snapshot named by its time (UTC), beside the other
# captures so that the fuzz targets start from them too. The snapshots: KSK-2010 alone, KSK-2017 published
# (2017-07-11), 30 days on, KSK-2017 signing (2018-10-11), KSK-2010 revoked (2019-01-11), KSK-2010 removed
# (2019-03-22).
capture-rollover:
    #!/usr/bin/env bash
    set -euo pipefail
    dir=testdata/dnssec
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    for at in 20170615085551 20170716113230 20170816120412 20181224040024 20190305003355 20190406221638; do
        url="https://web.archive.org/web/${at}id_/https://www.internic.net/domain/root.zone"
        curl -fsSL --retry 3 -o "$tmp/root.txt" "$url"
        { echo "; $url"; grep -E '^\.\s+[0-9]+\s+IN\s+(DNSKEY|RRSIG\s+DNSKEY)\s' "$tmp/root.txt"; } > "$tmp/rollover-$at.zone"
    done
    rm -f "$dir"/rollover-*.zone
    cp "$tmp"/rollover-*.zone "$dir/"

# Ask every public resolver of docs/providers/providers.yaml over the network, IPv4 and IPv6 (D67).
providers:
    cargo test -p dedens --features dnscrypt --test tests -- --ignored providers:: --nocapture

# Oblivious DoH against public targets: a stale key gets the 401, one refetch and an answer (RFC 9230 §4.3, D79).
odoh-live:
    cargo test -p dedens-net --features odoh --test tests -- --ignored odoh:: --nocapture

# The key exchange group public DoT and DoH servers take from our client: X25519MLKEM768 (D238).
tls-live:
    cargo test -p dedens-net --test tests -- --ignored tls::live --nocapture --test-threads 1

# X25519MLKEM768 between OpenSSL and our client and `dedensd`'s acceptor, both ways (D238): needs OpenSSL 3.5 or later.
tls-interop:
    cargo test -p dedens-net --test tests -- --ignored tls::openssl --nocapture

# The TLS handshakes of testdata/tls/ anew (D238): OpenSSL's ClientHello of its default groups (shares of
# X25519MLKEM768 and X25519), of classical groups and of the hybrid alone, each to Cloudflare's and Google's DNS over
# TLS; the ServerHellos they answer; the key shares of both. Needs OpenSSL 3.5 or later and the network.
tls-capture:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    for server in 'cloudflare 1.1.1.1:853 cloudflare-dns.com' 'google 8.8.8.8:853 dns.google'; do
        read -r name addr host <<< "$server"
        for groups in default X25519:P-256:P-384 X25519MLKEM768; do
            case "$groups" in default) kind=default; flag=() ;; X25519MLKEM768) kind=hybrid; flag=(-groups "$groups") ;;
                *) kind=classical; flag=(-groups "$groups") ;; esac
            echo | openssl s_client -connect "$addr" -servername "$host" -alpn dot -tls1_3 "${flag[@]}" -msg \
                2>/dev/null | perl -e "$(cat <<'PERL'
    # The first ClientHello and ServerHello of `openssl s_client -msg` as bytes, and the key shares in them.
    my ($prefix) = @ARGV;
    my (%seen, $type, $hex);
    sub shares {
        my ($type, $m) = @_;
        my $client = $type eq 'client_hello';
        my $p = 4 + 2 + 32;
        $p += 1 + ord substr $m, $p, 1;
        if ($client) { $p += 2 + unpack 'n', substr $m, $p, 2; $p += 1 + ord substr $m, $p, 1 } else { $p += 3 }
        my $end = $p + 2 + unpack 'n', substr $m, $p, 2;
        for ($p += 2; $p < $end;) {
            my ($ext, $len) = unpack 'nn', substr $m, $p, 4;
            my $data = substr $m, $p + 4, $len;
            $p += 4 + $len;
            next unless $ext == 51;
            for (my $q = $client ? 2 : 0; $q < length $data;) {
                my ($group, $klen) = unpack 'nn', substr $data, $q, 4;
                my $side = $client ? 'client' : 'server';
                open my $out, '>', sprintf('%s.%s_share.%04x', $prefix, $side, $group) or die;
                print $out substr $data, $q + 4, $klen;
                $q += 4 + $klen;
            }
        }
    }
    sub done {
        return unless $type;
        my $m = pack 'H*', $hex;
        open my $out, '>', "$prefix.$type" or die;
        print $out $m;
        shares($type, $m);
        $seen{$type} = 1;
        undef $type;
    }
    while (<STDIN>) {
        if ($type && /^ {4}((?:[0-9a-f]{2} ?)+)$/) { (my $h = $1) =~ s/ //g; $hex .= $h; next }
        done();
        if (/Handshake \[length \w+\], (Client|Server)Hello$/ && !$seen{lc "$1_hello"}) { $type = lc "$1_hello"; $hex = '' }
    }
    done();
    die "$prefix: no ServerHello\n" unless $seen{server_hello};
    PERL
    )" "$tmp/openssl-$kind-$name"
        done
    done
    rm -f testdata/tls/openssl-*
    cp "$tmp"/* testdata/tls/

# `dedensd` as an Oblivious DoH target for Cloudflare's odoh-rs over HTTP/3 (aioquic): needs uv and the network.
odoh-interop:
    uv run tests/interop/odoh.py

# Knot DNS as a secondary of `dedensd`: every test zone by AXFR, two by IXFR after a reload and its NOTIFY, unsigned
# and signed (D214, D217). Needs the Knot image of `authoritative-images`, `kdig` and `openssl`.
transfer-interop:
    DEDENS_CONTAINER={{ container }} bash tests/interop/knot-transfer.sh

# The cluster is on docker, or podman with `DEDENS_CONTAINER=podman`, one at a time; its kubeconfig is
# `target/kind/kubeconfig`, never yours. Outside the gate.
# Create the kind cluster `dedens` of a Kubernetes minor, 1.35 or 1.37, for `kind-capture` (D220).
kind-up minor="1.37":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ minor }}" in
        1.35) image="{{ kind_node_1_35 }}" ;;
        1.37) image="{{ kind_node_1_37 }}" ;;
        *) echo "kind-up: the minor is 1.35 or 1.37" >&2; exit 1 ;;
    esac
    if [[ "$({{ kind }} version)" != "kind {{ kind_version }} "* ]]; then
        echo "kind-up: needs kind {{ kind_version }}; DEDENS_KIND names the binary" >&2
        exit 1
    fi
    mkdir -p target/kind
    export KIND_EXPERIMENTAL_PROVIDER={{ container }} KUBECONFIG="$(pwd)/{{ kind_kubeconfig }}"
    {{ kind }} create cluster --name dedens --config testdata/kubernetes/kind.yaml --image "$image" --wait 180s

# About ten minutes; a cluster is captured once. Outside the gate.
# Capture the API server and CoreDNS of the cluster `kind-up` made, into testdata/kubernetes/<minor>/ (D220).
kind-capture:
    cargo build -q -p dedens
    KUBECONFIG="$(pwd)/{{ kind_kubeconfig }}" DEDENS=target/debug/dedens bash testdata/kubernetes/capture.sh

# `dedensd` of `just image`, deployed by deploy/kubernetes/ through testdata/kubernetes/golden/, and the static
# `dedens` of the Containerfile asking from the node; the answers in target/kind/golden/, a cluster asked once.
# Outside the gate; deep.yml's `kind` job.
# Ask CoreDNS and dedensd the captures' questions on the cluster `kind-up` made, and compare their answers (D229).
kind-golden:
    #!/usr/bin/env bash
    set -euo pipefail
    export KIND_EXPERIMENTAL_PROVIDER={{ container }} KUBECONFIG="$(pwd)/{{ kind_kubeconfig }}"
    {{ just_executable() }} image
    {{ container }} build -f Containerfile --target binaries -t localhost/dedens-binaries .
    id="$({{ container }} create localhost/dedens-binaries /dedens)"
    {{ container }} cp "$id:/dedens" target/kind/dedens
    {{ container }} rm "$id" > /dev/null
    rm -f target/kind/dedensd.tar
    {{ container }} save -o target/kind/dedensd.tar localhost/dedensd:latest
    {{ kind }} load image-archive target/kind/dedensd.tar --name dedens
    CONTAINER={{ container }} DEDENS=target/kind/dedens bash testdata/kubernetes/golden.sh target/kind/golden
    cargo run -q -p dedens-testkit --features kubernetes --example kind_golden -- target/kind/golden

# Delete the cluster of `kind-up`.
kind-down:
    KIND_EXPERIMENTAL_PROVIDER={{ container }} KUBECONFIG="$(pwd)/{{ kind_kubeconfig }}" {{ kind }} delete cluster --name dedens
    rm -f {{ kind_kubeconfig }}

# Each minor: `kind-up`, `kind-capture`, `kind-down`; the cluster is deleted on a failure too.
# Capture both Kubernetes minors of testdata/kubernetes/ (D220).
kind-capture-all:
    #!/usr/bin/env bash
    set -euo pipefail
    trap '{{ just_executable() }} kind-down' EXIT
    for minor in 1.35 1.37; do
        {{ just_executable() }} kind-up "$minor"
        {{ just_executable() }} kind-capture
        {{ just_executable() }} kind-down
    done

# Download every list of docs/blocklists/blocklists.yaml and check its format and freshness (D87, D88).
# GITHUB_TOKEN, when set, lifts GitHub's limit of 60 API requests an hour.
blocklists:
    cargo test -p dedensd --test tests -- --ignored lists::published --nocapture

# Install the pinned RAPx and the nightly's rustc internals. Needs Z3: `brew install z3` or
# `apt-get install libz3-dev`.
rapx-install:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v brew >/dev/null; then
        z3="$(brew --prefix z3)"
        export Z3_SYS_Z3_HEADER="$z3/include/z3.h" LIBRARY_PATH="$z3/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
    fi
    rustup toolchain install {{ nightly }} --profile minimal --component rustc-dev,rust-src,llvm-tools-preview
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    RUSTC="$rustc" rustup run {{ nightly }} cargo install rapx@{{ rapx_version }} --locked

# RAPx static analysis, outside the gate: use-after-free, double free and leaks by default; `just rapx opt` for
# optimization hints. Own target dir: RAPx runs `cargo clean --workspace` before each analysis.
rapx *args="check -f -m":
    #!/usr/bin/env bash
    set -euo pipefail
    # The nightly's own cargo first in PATH: RAPx calls `cargo`, which `rustup run` leaves to a Homebrew cargo
    # ahead in PATH, and the dependencies it builds don't load in RAPx's rustc.
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    CARGO_TARGET_DIR=target/rapx RUSTC="$rustc" rustup run {{ nightly }} cargo rapx {{ args }}

# Install the pinned Kani, then its nightly and CBMC into ~/.kani.
kani-install:
    cargo install --locked kani-verifier@{{ kani_version }}
    cargo kani setup

# Unzip the pinned Verus release into target/verus-<version> and install the rustc it is built on.
verus-install:
    #!/usr/bin/env bash
    set -euo pipefail
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) platform=arm64-macos ;;
        Darwin-x86_64) platform=x86-macos ;;
        Linux-aarch64) platform=arm64-linux ;;
        Linux-x86_64) platform=x86-linux ;;
        *) echo "verus-install: no Verus release for $(uname -sm)" >&2; exit 1 ;;
    esac
    dir=target/verus-{{ verus_version }}
    zip="$(mktemp)"
    trap 'rm -f "$zip"' EXIT
    curl -fsSL -o "$zip" "https://github.com/verus-lang/verus/releases/download/release/{{ verus_version }}/verus-{{ verus_version }}-$platform.zip"
    rm -rf "$dir" && mkdir -p "$dir"
    unzip -q "$zip" -d "$dir"
    mv "$dir/verus-$platform"/* "$dir" && rmdir "$dir/verus-$platform"
    toolchain="$(sed -n 's/.*"toolchain": "\([^ "]*\).*/\1/p' "$dir/version.json")"
    rustup toolchain install --profile minimal "$toolchain"

# Pin vstd to the version Verus's toolchain manifest names for the release of `verus_version` (D180), and resolve both
# lock files against it. The manifest is on Verus's main once the release's bot pull request is merged: until then
# this fails, and a rerun picks it up.
vstd-sync:
    #!/usr/bin/env bash
    set -euo pipefail
    url="https://raw.githubusercontent.com/verus-lang/verus/main/source/cargo-verus/toolchain-manifests/{{ verus_version }}.toml"
    manifest=$(curl -fsSL "$url") || { echo "vstd-sync: no toolchain manifest for Verus {{ verus_version }} at $url" >&2; exit 1; }
    vstd=$(sed -nE 's/^vstd = "([^"]+)"$/\1/p' <<< "$manifest")
    [[ -n "$vstd" ]] || { echo "vstd-sync: the manifest of Verus {{ verus_version }} names no vstd" >&2; exit 1; }
    sed -i.bak -E "s/^vstd = \"=[^\"]+\"/vstd = \"=$vstd\"/" Cargo.toml && rm Cargo.toml.bak
    grep -q "^vstd = \"=$vstd\"" Cargo.toml || { echo "vstd-sync: no vstd pin in Cargo.toml" >&2; exit 1; }
    cargo metadata --format-version 1 > /dev/null
    cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null

# Verus's proofs of dedens-proto and dedens-dnssec (D180), outside the gate; its own target dir, target/verus. `--cfg
# verus_keep_ghost` brings in vstd, which no other build has.
verus *args:
    #!/usr/bin/env bash
    set -euo pipefail
    dir="$PWD/target/verus-{{ verus_version }}"
    [[ -x "$dir/cargo-verus" ]] || just verus-install
    export PATH="$dir:$PATH" RUSTFLAGS="--cfg verus_keep_ghost"
    cargo verus verify -p dedens-proto -p dedens-dnssec --target-dir target/verus --check-toolchain {{ args }}

# Kani's proofs of `package` for every small input (D145), outside the gate: all of them by default, one with
# `just kani dedens-proto --harness name_decoding`. Its own target dir, target/kani.
kani package *args:
    cargo kani -p {{ package }} {{ args }}

# The Kani proofs that take under a minute each (D145), as `package:proof`: on each pull request in `deep.yml`,
# informational. A name that matches no proof fails the recipe.
kani-fast:
    #!/usr/bin/env bash
    set -euo pipefail
    fast=(
        dedens-cache:the_cut_is_the_highest_whole_one
        dedens-net:a_nibble_reads_back_what_was_written
        dedens-odoh:a_parsed_message_encodes_back
        dedens-odoh:a_parsed_plaintext_encodes_back
        dedens-proto:a_decoded_subnet_encodes_back
        dedens-proto:edns_appending
        dedens-proto:header_peeking
        dedens-proto:header_round_trip
        dedens-proto:zero_bytes_marks_the_zero_bytes
    )
    for package in $(printf '%s\n' "${fast[@]}" | cut -d: -f1 | sort -u); do
        args=()
        for entry in "${fast[@]}"; do
            [[ "${entry%%:*}" == "$package" ]] || continue
            proof="${entry#*:}"
            if ! grep -rq "fn $proof()" "crates/$package/src"; then
                echo "kani-fast: no proof $proof in crates/$package/src" >&2
                exit 1
            fi
            args+=(--harness "$proof")
        done
        cargo kani -p "$package" "${args[@]}"
    done

# Download every RFC linked from docs/rfc/list.md into docs/rfc/archive/, as plain text from rfc-editor.org; every
# Internet-Draft (at the revision linked) from ietf.org; and every other text linked there by a .txt URL (a draft at
# one revision, a text at one commit), under the lowercased name of the URL's file.
rfc-archive:
    mkdir -p docs/rfc/archive
    grep -oE "datatracker\.ietf\.org/doc/html/rfc[0-9]+" docs/rfc/list.md | grep -oE "[0-9]+$" | sort -un \
        | xargs -P 8 -I{} curl -fsSL --retry 3 -o docs/rfc/archive/rfc{}.txt https://www.rfc-editor.org/rfc/rfc{}.txt
    grep -oE "datatracker\.ietf\.org/doc/html/draft-[a-z0-9-]+-[0-9]+" docs/rfc/list.md | grep -oE "draft-.*$" | sort -u \
        | xargs -P 8 -I{} curl -fsSL --retry 3 -o docs/rfc/archive/{}.txt https://www.ietf.org/archive/id/{}.txt
    grep -oE "https://[^ )]+\.txt" docs/rfc/list.md | sort -u | while read -r url; do \
        curl -fsSL --retry 3 -o "docs/rfc/archive/$(basename "$url" | tr '[:upper:]' '[:lower:]')" "$url"; done

# Refresh IANA's data the crates bundle. For `dedens-roots` (D126): the root hints, and the TLD list cut to the members
# the crate reads (the order of the domains kept, the managers, contacts and dates dropped); the test copy, a few
# entries in full, from the same download. For `dedens-dnssec` (D72, D127): `root-anchors.xml` and its `.p7s`, checked
# against ICANN's CA bundled in `src/icannbundle.pem` (RFC 9718 §3.2), then the DS records of its `KeyDigest` entries
# valid now in `src/root.ds` and its signing time in `src/root.signed_at`, the earliest `verified` accepts; the pair
# goes to `testdata/dnssec` with the time of the run. A changed CA bundle stops the recipe before it writes anything:
# it is the trust root, replaced by hand once checked out of band (D127).
roots:
    #!/usr/bin/env bash
    set -euo pipefail
    src=crates/dedens-roots/src
    dnssec=crates/dedens-dnssec/src
    anchors=https://data.iana.org/root-anchors
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    for file in root-anchors.xml root-anchors.p7s icannbundle.pem; do
        curl -fsSL --retry 3 -o "$tmp/$file" "$anchors/$file"
    done
    if ! cmp -s "$tmp/icannbundle.pem" "$dnssec/icannbundle.pem"; then
        echo "roots: $anchors/icannbundle.pem changed: check it out of band, then copy it to $dnssec/" >&2
        exit 1
    fi
    curl -fsSL --retry 3 -o "$tmp/named.root" https://www.internic.net/domain/named.root
    curl -fsSL --retry 3 -o "$tmp/tlds.json" https://data.iana.org/TLD/v1/tlds.json
    now="$(date -u +%s)"
    {
        echo "; Root zone trust anchors (RFC 9718): the KeyDigest entries of IANA's signed root-anchors.xml valid on $(date -u +%Y-%m-%d)."
        echo "; Source: $anchors/root-anchors.xml. Written by \`just roots\`, never by hand."
        cargo run -q -p dedens-dnssec --features fetch-anchors --example root_anchors -- \
            "$tmp/root-anchors.xml" "$tmp/root-anchors.p7s" "$tmp/root.signed_at"
    } > "$tmp/root.ds"
    cp "$tmp/named.root" "$src/named.root"
    jq -c '{meta, domains: [.domains[] | {name, status, type, nameservers, ds_records}
        + (if .purpose then {purpose} else {} end)]}' "$tmp/tlds.json" > "$src/tlds.json"
    jq '.domains |= map(select(.name | IN("arpa", "com", "fr", "onion", "xn--0zwm56d", "xn--p1ai")))' "$tmp/tlds.json" \
        > crates/dedens-roots/tests/data/tlds.json
    cp "$tmp/root-anchors.xml" "$tmp/root-anchors.p7s" testdata/dnssec/
    echo "$now" > testdata/dnssec/root-anchors.captured_at
    for file in root.ds root.signed_at; do
        mv "$tmp/$file" "$dnssec/$file"
        chmod 644 "$dnssec/$file"
    done
    cat "$dnssec/root.ds"

# Capture the RDAP answers that `dedens +tld` (D129) and `+rdap` (D130) are tested and fuzzed on, as received:
# `<tld>.json` for `https://rdap.iana.org/domain/<tld>` (RFC 9082 §3.1.3), a 404 for a special-use name and for no
# TLD at all; IANA's bootstrap file `dns.json` (RFC 9224 §4); `<name>.json` from its TLD's server found there, each
# of the HTTP status `+rdap`'s tests expect: Verisign's (com), Nominet's (uk, RFC 9537 redactions by empty value),
# Public Interest Registry's (org, a redaction by removal, a 400 for a name under a domain).
rdap-capture:
    #!/usr/bin/env bash
    set -euo pipefail
    for tld in fr com xn--p1ai onion zzzz; do
        status="$(curl -sS --retry 3 -H 'accept: application/rdap+json' -o "testdata/rdap/$tld.json" \
            -w '%{http_code}' "https://rdap.iana.org/domain/$tld")"
        case "$status" in 200|404) ;; *) echo "$tld: HTTP $status" >&2; exit 1 ;; esac
    done
    curl -fsS --retry 3 -o testdata/rdap/dns.json https://data.iana.org/rdap/dns.json
    while read -r name expected; do
        base="$(jq -r --arg tld "${name##*.}" \
            '.services[] | select(.[0] | index($tld)) | .[1][] | select(startswith("https://"))' testdata/rdap/dns.json)"
        status="$(curl -sS --retry 3 -H 'accept: application/rdap+json' -o "testdata/rdap/$name.json" \
            -w '%{http_code}' "${base}domain/$name")"
        [ "$status" = "$expected" ] || { echo "$name: HTTP $status, not $expected" >&2; exit 1; }
    done <<'EOF'
    example.com 200
    dedens-no-such-name.com 404
    bbc.co.uk 200
    www.bbc.co.uk 404
    wikipedia.org 200
    www.wikipedia.org 400
    EOF
