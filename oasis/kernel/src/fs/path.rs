//! Simple POSIX-like path parser, no_std-friendly.

use core::fmt;

#[derive(Clone, Copy)]
pub struct Path<'a> {
    inner: &'a str,
}

impl<'a> Path<'a> {
    pub fn new(s: &'a str) -> Self { Self { inner: s.trim_start_matches('/') } }

    pub fn components(&self) -> impl Iterator<Item = &'a str> {
        self.inner
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .filter(|c| *c != "..") // disallowed in our model
    }

    pub fn as_str(&self) -> &'a str { self.inner }
}

impl<'a> From<&'a str> for Path<'a> {
    fn from(s: &'a str) -> Self { Path::new(s) }
}

impl fmt::Debug for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Path({:?})", self.inner)
    }
}

#[test]
fn component_split() {
    let p = Path::new("/usr/bin/ls");
    assert_eq!(p.components().collect::<Vec<_>>(), vec!["usr", "bin", "ls"]);
}
