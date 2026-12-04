//! [`Keys`]: the lookup key of each node of a zone, which its bisections compare (D206).

use core::cmp::Ordering;

use dedens_proto::{MAX_KEY_LEN, Name};

/// The key of each node, [`Name::key`], in the nodes' order, end to end in one buffer: a bisection compares bytes
/// with `memcmp`, where comparing names reads each label from its length byte, and reads the keys from two
/// arrays rather than a box per name. Knot searches its zones by the same kind of key (`knot_dname_lf`).
///
/// Built with the nodes by `Builder::finish`, so a load, [`Zone::apply`](crate::Zone::apply) and
/// [`Zone::update`](crate::Zone::update) each keep them in step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Keys {
    bytes: Box<[u8]>,
    /// Where each key starts in `bytes`, and past the last, where the last ends: one more than the nodes.
    starts: Box<[usize]>,
}

impl Keys {
    /// The keys of `names`, which are in canonical order.
    pub(crate) fn new<'n>(names: impl ExactSizeIterator<Item = &'n Name<'static>>) -> Self {
        let mut starts = Vec::with_capacity(names.len() + 1);
        let mut bytes = Vec::new();
        let mut buf = [0; MAX_KEY_LEN];
        starts.push(0);
        for name in names {
            bytes.extend_from_slice(name.key(&mut buf));
            starts.push(bytes.len());
        }
        Self {
            bytes: bytes.into_boxed_slice(),
            starts: starts.into_boxed_slice(),
        }
    }

    /// The key of the node at `at`.
    pub(crate) fn get(&self, at: usize) -> Option<&[u8]> {
        self.bytes
            .get(*self.starts.get(at)?..*self.starts.get(at + 1)?)
    }

    /// The node of `name`.
    pub(crate) fn position(&self, name: &Name<'_>) -> Option<usize> {
        let count = self.starts.len().saturating_sub(1);
        self.search(name.key(&mut [0; MAX_KEY_LEN]), count).ok()
    }

    /// The node of `key` among the first `count`, or where it would be: the bisection of `slice::binary_search`.
    pub(crate) fn search(&self, key: &[u8], count: usize) -> Result<usize, usize> {
        let (mut low, mut high) = (0, count);
        while low < high {
            let mid = low + (high - low) / 2;
            match self.get(mid).map(|at| at.cmp(key)) {
                Some(Ordering::Less) => low = mid + 1,
                Some(Ordering::Greater) | None => high = mid,
                Some(Ordering::Equal) => return Ok(mid),
            }
        }
        Err(low)
    }
}
