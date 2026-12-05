//! [`Keys`]: the lookup key of each node of a zone, which its bisections compare (D206).

use core::cmp::Ordering;

use dedens_proto::{MAX_KEY_LEN, Name};

/// The key of the wildcard `*` child of the name whose key is `parent`, written into `buf`: the label `*` after the
/// parent's, so that no name is built for it. `None` when it does not fit, past the longest name.
pub(crate) fn wildcard_key<'b>(parent: &[u8], buf: &'b mut [u8; MAX_KEY_LEN]) -> Option<&'b [u8]> {
    const LABEL: &[u8] = b"*\0";
    let star = buf.get_mut(..parent.len() + LABEL.len())?;
    let (key, label) = star.split_at_mut(parent.len());
    key.copy_from_slice(parent);
    label.copy_from_slice(LABEL);
    Some(star)
}

/// The key of each node, [`Name::key`], in the nodes' order, end to end in one buffer: a bisection compares bytes
/// with `memcmp`, where comparing names reads each label from its length byte, and reads the keys from two
/// arrays rather than a box per name. Knot searches its zones by the same kind of key (`knot_dname_lf`).
///
/// Built with the nodes by `Builder::finish`, so a load, [`Zone::apply`](crate::Zone::apply) and
/// [`Zone::update`](crate::Zone::update) each keep them in step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Keys {
    bytes: Box<[u8]>,
    /// Where each key starts in `bytes`, and past the last, where the last ends: one more than the nodes. `usize`, not
    /// `u32`: `Limits::names` names of 504 bytes of key are about 8 GiB, so no 32-bit offset holds every zone a load admits.
    starts: Box<[usize]>,
}

impl Keys {
    /// The keys of `names`, which are in canonical order.
    ///
    /// A key is its name's wire length less one, and one more for each label byte of 0 or 1: the buffer is sized
    /// from the wire lengths, so it does not grow by doubling, which would hold up to twice the keys at its peak.
    /// `into_boxed_slice` gives back the spare byte of each name.
    pub(crate) fn new<'n>(names: impl ExactSizeIterator<Item = &'n Name<'static>> + Clone) -> Self {
        let mut starts = Vec::with_capacity(names.len() + 1);
        let mut bytes = Vec::with_capacity(names.clone().map(Name::wire_len).sum());
        let mut buf = [0; MAX_KEY_LEN];
        starts.push(0);
        for name in names {
            bytes.extend_from_slice(name.key(&mut buf));
            starts.push(bytes.len());
        }
        let keys = Self {
            bytes: bytes.into_boxed_slice(),
            starts: starts.into_boxed_slice(),
        };
        debug_assert!(
            (1..keys.len()).all(|at| keys.get(at - 1) < keys.get(at)),
            "node keys in canonical order, as the nodes are"
        );
        keys
    }

    /// How many nodes there are: the one count every search is bounded by.
    pub(crate) fn len(&self) -> usize {
        self.starts.len().saturating_sub(1)
    }

    /// The key of the node at `at`.
    pub(crate) fn get(&self, at: usize) -> Option<&[u8]> {
        self.bytes
            .get(*self.starts.get(at)?..*self.starts.get(at + 1)?)
    }

    /// The node of `name`.
    pub(crate) fn position(&self, name: &Name<'_>) -> Option<usize> {
        self.search(name.key(&mut [0; MAX_KEY_LEN])).ok()
    }

    /// The node of `key`, or where it would be: the bisection of `slice::binary_search`.
    pub(crate) fn search(&self, key: &[u8]) -> Result<usize, usize> {
        self.bisect(key, self.len())
    }

    /// The node of `key` among those before `at`, or where it would be.
    ///
    /// # Panics
    ///
    /// When `at` is past the nodes.
    pub(crate) fn search_before(&self, key: &[u8], at: usize) -> Result<usize, usize> {
        self.bisect(key, at)
    }

    fn bisect(&self, key: &[u8], count: usize) -> Result<usize, usize> {
        let (mut low, mut high) = (0, count);
        while low < high {
            let mid = low + (high - low) / 2;
            let node = self.get(mid).expect("a bisection stays within the nodes");
            match node.cmp(key) {
                Ordering::Less => low = mid + 1,
                Ordering::Greater => high = mid,
                Ordering::Equal => return Ok(mid),
            }
        }
        Err(low)
    }
}
