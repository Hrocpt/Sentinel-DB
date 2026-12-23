//! Trộn nhiều nguồn đã sắp xếp; nguồn đứng sau (mới hơn) thắng.
use crate::format::Entry;
use std::io;
use std::iter::Peekable;

pub type Source<'a> = Box<dyn Iterator<Item = io::Result<Entry>> + 'a>;

pub struct Merge<'a>(Vec<Peekable<Source<'a>>>);

impl<'a> Merge<'a> {
    pub fn new(sources: Vec<Source<'a>>) -> Self {
        Merge(sources.into_iter().map(Iterator::peekable).collect())
    }
}

impl Iterator for Merge<'_> {
    type Item = io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut min: Option<Vec<u8>> = None;
        for s in &mut self.0 {
            match s.peek() {
                Some(Ok(e)) => {
                    if min.as_ref().map_or(true, |m| e.key < *m) {
                        min = Some(e.key.clone());
                    }
                }
                Some(Err(_)) => return s.next(),
                None => {}
            }
        }
        let min = min?;
        let mut newest = None;
        for s in &mut self.0 {
            if matches!(s.peek(), Some(Ok(e)) if e.key == min) {
                newest = s.next();
            }
        }
        newest
    }
}
