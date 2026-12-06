//! Targets of dedens-kubernetes: a watch stream of the API server (D223).

use dedens_kubernetes::{EndpointSlice, Event, FrameError, Lines, Namespace, Service};

/// Arbitrary bytes as a watch stream, pushed in two parts cut where the first byte says: `Lines` cuts lines that, each
/// with its newline, and the bytes left make the stream again, and each line parses as an event of each kind, the
/// name of a Service read a label.
///
/// # Panics
///
/// On a panic of `dedens-kubernetes`, on lines that do not make the stream, or on a Service name of over 63 bytes.
pub fn kubernetes_event(data: &[u8]) {
    let cut = data
        .first()
        .map_or(0, |&byte| usize::from(byte) % (data.len() + 1));
    let (first, second) = data.split_at(cut);
    let mut stream = Lines::new();
    let mut seen = Vec::with_capacity(data.len());
    for part in [first, second] {
        stream.push(part);
        while let Ok(Some(line)) = stream.line() {
            assert!(!line.contains(&b'\n'), "a newline in a line");
            seen.extend_from_slice(line);
            seen.push(b'\n');
            if let Ok(Event::Added(service) | Event::Modified(service) | Event::Deleted(service)) =
                Event::<Service>::parse(line)
            {
                assert!(
                    service.name().as_str().len() <= 63,
                    "a name of over 63 bytes"
                );
            }
            drop(Event::<EndpointSlice>::parse(line));
            drop(Event::<Namespace>::parse(line));
        }
    }
    assert!(data.starts_with(&seen), "the lines are the stream's");
    let left = data.len() - seen.len();
    let end = if left == 0 {
        Ok(())
    } else {
        Err(FrameError::Truncated(left))
    };
    assert_eq!(
        stream.finish(),
        end,
        "the lines and the rest make the stream"
    );
}
