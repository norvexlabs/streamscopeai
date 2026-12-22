//! The guest's side of the value format: `../../src/wire.rs` documents it.

use monty_types::{MontyObject, ObjectRef};

/// Nesting a returned value may have; the host refuses deeper ones too.
const MAX_DEPTH: usize = 64;
/// Strings at least this long are numbered, so one returned unchanged is not copied.
const NUMBERED_FROM: usize = 32;

struct Reader<'a> {
    rest: &'a [u8],
    keys: Vec<&'a str>,
    texts: Vec<&'a str>,
}

/// Reads the value the host wrote. The host is trusted: a malformed input is a trap.
pub fn read(input: &[u8]) -> (MontyObject, Vec<&str>) {
    let mut reader = Reader { rest: input, keys: Vec::new(), texts: Vec::new() };
    for _ in 0..reader.u8() {
        let len = reader.u8().into();
        let key = reader.text(len);
        reader.keys.push(key);
    }
    let value = reader.value();
    (value, reader.texts)
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.rest.split_at(n);
        self.rest = rest;
        head
    }

    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn len(&mut self) -> usize {
        u32::from_le_bytes(self.take(4).try_into().expect("four bytes")) as usize
    }

    fn text(&mut self, len: usize) -> &'a str {
        str::from_utf8(self.take(len)).expect("the host writes UTF-8")
    }

    fn value(&mut self) -> MontyObject {
        match self.u8() {
            b'n' => MontyObject::none(),
            b't' => MontyObject::bool(true),
            b'f' => MontyObject::bool(false),
            b'i' => MontyObject::int(i64::from_le_bytes(self.take(8).try_into().expect("eight bytes"))),
            b's' => {
                let len = self.len();
                let text = self.text(len);
                if len >= NUMBERED_FROM {
                    self.texts.push(text);
                }
                MontyObject::string(text)
            }
            b'a' => {
                let items: Vec<_> = (0..self.len()).map(|_| self.value()).collect();
                MontyObject::list(items)
            }
            b'o' => {
                let pairs: Vec<_> = (0..self.len())
                    .map(|_| {
                        let key = usize::from(self.u8());
                        (MontyObject::string(self.keys[key]), self.value())
                    })
                    .collect();
                MontyObject::dict(pairs)
            }
            b'm' => {
                let pairs: Vec<_> = (0..self.len())
                    .map(|_| {
                        let len = self.len();
                        (MontyObject::string(self.text(len)), self.value())
                    })
                    .collect();
                MontyObject::dict(pairs)
            }
            other => unreachable!("value tag {other}"),
        }
    }
}

/// Writes the script's result. A value the format cannot hold is an error that
/// names it, never left out.
pub fn write(value: ObjectRef<'_>, texts: &[&str]) -> Result<Vec<u8>, String> {
    let mut writer = Writer { out: Vec::with_capacity(4096), texts, next: 0 };
    writer.value(value, 0)?;
    Ok(writer.out)
}

struct Writer<'a> {
    out: Vec<u8>,
    texts: &'a [&'a str],
    /// Where the next unchanged string is looked for first: they mostly come back in order.
    next: usize,
}

impl Writer<'_> {
    fn head(&mut self, tag: u8, n: usize) -> Result<(), String> {
        let n = u32::try_from(n).map_err(|_| "the result is too large".to_owned())?;
        self.out.push(tag);
        self.out.extend_from_slice(&n.to_le_bytes());
        Ok(())
    }

    fn numbered(&mut self, text: &str) -> Option<usize> {
        if text.len() < NUMBERED_FROM {
            return None;
        }
        let found = (self.next..self.texts.len()).chain(0..self.next).find(|&i| self.texts[i] == text)?;
        self.next = found + 1;
        Some(found)
    }

    fn value(&mut self, value: ObjectRef<'_>, depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("the result is nested too deeply".to_owned());
        }
        if let Some(text) = value.as_str() {
            if let Some(number) = self.numbered(text) {
                return self.head(b'r', number);
            }
            self.head(b's', text.len())?;
            self.out.extend_from_slice(text.as_bytes());
        } else if let Some(flag) = value.as_bool() {
            self.out.push(if flag { b't' } else { b'f' });
        } else if let Some(pairs) = value.pairs() {
            self.head(b'm', pairs.len())?;
            for (key, item) in pairs {
                let key = key.as_str().ok_or_else(|| format!("a dict key must be a string, not {}", key.type_name()))?;
                let len = u32::try_from(key.len()).map_err(|_| "the result is too large".to_owned())?;
                self.out.extend_from_slice(&len.to_le_bytes());
                self.out.extend_from_slice(key.as_bytes());
                self.value(item, depth + 1)?;
            }
        } else if matches!(value.type_name(), "list" | "tuple") {
            let items = value.items().unwrap_or_default();
            self.head(b'a', items.len())?;
            for item in items {
                self.value(item, depth + 1)?;
            }
        } else {
            match (value.type_name(), value.as_int()) {
                ("NoneType", _) => self.out.push(b'n'),
                ("int", Some(number)) => {
                    self.out.push(b'i');
                    self.out.extend_from_slice(&number.to_le_bytes());
                }
                (other, _) => return Err(format!("the result holds a value a script cannot return ({other})")),
            }
        }
        Ok(())
    }
}
