//! Remembers which rows match the filter box, so a long list is searched when the question changes and
//! not on every frame.

use omnidecomp_viewmodel::{List, Loaded};

#[derive(Default)]
pub(crate) struct FilterCache {
    key: Option<(List, String)>,
    rows: Vec<usize>,
}

impl FilterCache {
    pub(crate) fn rows(&mut self, loaded: &Loaded, list: List, needle: &str) -> &[usize] {
        if !self.key.as_ref().is_some_and(|(l, n)| *l == list && n == needle) {
            self.rows = loaded.filter(list, needle);
            self.key = Some((list, needle.to_string()));
        }
        &self.rows
    }

    /// Call when another file is loaded.
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}
