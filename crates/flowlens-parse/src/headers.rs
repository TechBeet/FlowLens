//! Shared header representation (case-insensitive, preserves duplicates and order).

use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct Headers {
    entries: Vec<(String, String)>,     // (lowercase_name, original_value)
    index: HashMap<String, Vec<usize>>, // lowercase_name -> indices in entries
}

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: &str, value: &str) {
        let lname = name.to_ascii_lowercase();
        let idx = self.entries.len();
        self.entries.push((lname.clone(), value.to_string()));
        self.index.entry(lname).or_default().push(idx);
    }

    /// Rebuild from `(name, value)` pairs (e.g. a [`HttpDetail`]'s header
    /// list); names are lowercased exactly like [`Headers::insert`].
    pub fn from_pairs(pairs: &[(String, String)]) -> Self {
        let mut h = Self::new();
        for (name, value) in pairs {
            h.insert(name, value);
        }
        h
    }

    pub fn get(&self, name: &str) -> Option<&String> {
        let lname = name.to_ascii_lowercase();
        self.index
            .get(&lname)
            .and_then(|v| self.entries.get(v[0]))
            .map(|e| &e.1)
    }

    pub fn get_all(&self, name: &str) -> impl Iterator<Item = &String> {
        let lname = name.to_ascii_lowercase();
        self.index
            .get(&lname)
            .into_iter()
            .flat_map(move |v| v.iter().map(move |&i| &self.entries[i].1))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl PartialEq for Headers {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for Headers {}
