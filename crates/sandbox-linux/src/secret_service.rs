//! A minimal Secret Service client (`org.freedesktop.secrets` on the session D-Bus) for
//! `os-store:` sources and `muzzle secret` (CRED-SRC-005, CLI-SEC-003).
//!
//! Pure Rust, no libdbus: SASL `EXTERNAL` over the bus's Unix socket and just enough of the
//! D-Bus wire format for the calls used here. Secrets travel in the `plain` session algorithm,
//! which is what every provider offers over the local bus.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const DEST: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const PROMPT_IFACE: &str = "org.freedesktop.Secret.Prompt";
/// How long a provider prompt (unlock, confirm) may stay open.
const PROMPT_WAIT: Duration = Duration::from_secs(120);
const CALL_WAIT: Duration = Duration::from_secs(25);

/// Why the store could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No bus, or no provider owns `org.freedesktop.secrets`.
    Unavailable(String),
    NotFound,
    /// The developer dismissed a provider prompt.
    Dismissed,
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unavailable(m) => write!(f, "Secret Service unavailable: {m}"),
            Error::NotFound => write!(f, "no such Secret Service item"),
            Error::Dismissed => write!(f, "the Secret Service prompt was dismissed"),
            Error::Other(m) => write!(f, "Secret Service error: {m}"),
        }
    }
}

fn other(e: impl std::fmt::Display) -> Error {
    Error::Other(e.to_string())
}

// ── Values and marshalling ──

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum V {
    Byte(u8),
    Bool(bool),
    U32(u32),
    Str(String),
    Obj(String),
    Sig(String),
    /// An array with its element signature (needed when empty).
    Array(String, Vec<V>),
    Struct(Vec<V>),
    Dict(Box<V>, Box<V>),
    Variant(Box<V>),
}

impl V {
    fn sig(&self) -> String {
        match self {
            V::Byte(_) => "y".into(),
            V::Bool(_) => "b".into(),
            V::U32(_) => "u".into(),
            V::Str(_) => "s".into(),
            V::Obj(_) => "o".into(),
            V::Sig(_) => "g".into(),
            V::Array(e, _) => format!("a{e}"),
            V::Struct(f) => format!("({})", f.iter().map(V::sig).collect::<String>()),
            V::Dict(k, v) => format!("{{{}{}}}", k.sig(), v.sig()),
            V::Variant(_) => "v".into(),
        }
    }
    fn bytes(b: &[u8]) -> V {
        V::Array("y".into(), b.iter().map(|x| V::Byte(*x)).collect())
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            V::Str(s) | V::Obj(s) | V::Sig(s) => Some(s),
            _ => None,
        }
    }
    fn as_bytes(&self) -> Option<Vec<u8>> {
        match self {
            V::Array(_, v) => v
                .iter()
                .map(|x| match x {
                    V::Byte(b) => Some(*b),
                    _ => None,
                })
                .collect(),
            _ => None,
        }
    }
    fn items(&self) -> &[V] {
        match self {
            V::Array(_, v) | V::Struct(v) => v,
            _ => &[],
        }
    }
}

fn align_of(c: u8) -> usize {
    match c {
        b'y' | b'g' | b'v' => 1,
        b'n' | b'q' => 2,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 4,
    }
}

/// End (exclusive) of the single complete type starting at `i`.
fn sig_end(s: &[u8], i: usize) -> Result<usize, Error> {
    match s.get(i) {
        Some(b'a') => sig_end(s, i + 1),
        Some(open @ (b'(' | b'{')) => {
            let close = if *open == b'(' { b')' } else { b'}' };
            let mut j = i + 1;
            while s.get(j) != Some(&close) {
                if j >= s.len() {
                    return Err(other("bad signature"));
                }
                j = sig_end(s, j)?;
            }
            Ok(j + 1)
        }
        Some(_) => Ok(i + 1),
        None => Err(other("bad signature")),
    }
}

struct W {
    b: Vec<u8>,
}

impl W {
    fn pad(&mut self, n: usize) {
        while !self.b.len().is_multiple_of(n) {
            self.b.push(0);
        }
    }
    fn u32(&mut self, v: u32) {
        self.pad(4);
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    fn put(&mut self, v: &V) {
        match v {
            V::Byte(x) => self.b.push(*x),
            V::Bool(x) => self.u32(*x as u32),
            V::U32(x) => self.u32(*x),
            V::Str(s) | V::Obj(s) => {
                self.u32(s.len() as u32);
                self.b.extend_from_slice(s.as_bytes());
                self.b.push(0);
            }
            V::Sig(s) => {
                self.b.push(s.len() as u8);
                self.b.extend_from_slice(s.as_bytes());
                self.b.push(0);
            }
            V::Array(e, items) => {
                self.u32(0);
                let at = self.b.len() - 4;
                self.pad(align_of(e.as_bytes()[0]));
                let start = self.b.len();
                for x in items {
                    self.put(x);
                }
                let len = (self.b.len() - start) as u32;
                self.b[at..at + 4].copy_from_slice(&len.to_le_bytes());
            }
            V::Struct(f) => {
                self.pad(8);
                for x in f {
                    self.put(x);
                }
            }
            V::Dict(k, val) => {
                self.pad(8);
                self.put(k);
                self.put(val);
            }
            V::Variant(x) => {
                self.put(&V::Sig(x.sig()));
                self.put(x);
            }
        }
    }
}

struct R<'a> {
    b: &'a [u8],
    p: usize,
    le: bool,
}

impl R<'_> {
    fn align(&mut self, n: usize) {
        self.p = self.p.div_ceil(n) * n;
    }
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let s = self
            .b
            .get(self.p..self.p + n)
            .ok_or_else(|| other("short message"))?;
        self.p += n;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        self.align(4);
        let s: [u8; 4] = self.take(4)?.try_into().expect("4 bytes");
        Ok(if self.le {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    }
    fn string(&mut self) -> Result<String, Error> {
        let n = self.u32()? as usize;
        let s = String::from_utf8_lossy(self.take(n)?).into_owned();
        self.take(1)?;
        Ok(s)
    }
    fn signature(&mut self) -> Result<String, Error> {
        let n = self.take(1)?[0] as usize;
        let s = String::from_utf8_lossy(self.take(n)?).into_owned();
        self.take(1)?;
        Ok(s)
    }
    fn get(&mut self, sig: &[u8], i: usize) -> Result<V, Error> {
        let c = *sig.get(i).ok_or_else(|| other("bad signature"))?;
        Ok(match c {
            b'y' => V::Byte(self.take(1)?[0]),
            b'b' => V::Bool(self.u32()? != 0),
            b'u' | b'i' | b'h' => V::U32(self.u32()?),
            b'n' | b'q' => {
                self.align(2);
                self.take(2)?;
                V::U32(0)
            }
            b'x' | b't' | b'd' => {
                self.align(8);
                self.take(8)?;
                V::U32(0)
            }
            b's' => V::Str(self.string()?),
            b'o' => V::Obj(self.string()?),
            b'g' => V::Sig(self.signature()?),
            b'v' => {
                let s = self.signature()?;
                V::Variant(Box::new(self.get(s.as_bytes(), 0)?))
            }
            b'a' => {
                let n = self.u32()? as usize;
                let elem = &sig[i + 1..sig_end(sig, i + 1)?];
                self.align(align_of(elem[0]));
                let end = self.p + n;
                let mut items = vec![];
                while self.p < end {
                    items.push(self.get(elem, 0)?);
                }
                V::Array(String::from_utf8_lossy(elem).into_owned(), items)
            }
            b'(' => {
                self.align(8);
                let end = sig_end(sig, i)? - 1;
                let mut j = i + 1;
                let mut f = vec![];
                while j < end {
                    f.push(self.get(sig, j)?);
                    j = sig_end(sig, j)?;
                }
                V::Struct(f)
            }
            b'{' => {
                self.align(8);
                let k = self.get(sig, i + 1)?;
                let v = self.get(sig, sig_end(sig, i + 1)?)?;
                V::Dict(Box::new(k), Box::new(v))
            }
            _ => return Err(other(format!("unsupported type {}", c as char))),
        })
    }
    fn all(&mut self, sig: &str) -> Result<Vec<V>, Error> {
        let s = sig.as_bytes();
        let mut i = 0;
        let mut out = vec![];
        while i < s.len() {
            out.push(self.get(s, i)?);
            i = sig_end(s, i)?;
        }
        Ok(out)
    }
}

/// One received message.
#[derive(Debug)]
struct Msg {
    ty: u8,
    reply_serial: Option<u32>,
    path: Option<String>,
    #[allow(dead_code)]
    interface: Option<String>,
    member: Option<String>,
    error: Option<String>,
    body: Vec<V>,
}

/// Encode a method call.
fn call_bytes(
    serial: u32,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    args: &[V],
) -> Vec<u8> {
    let mut body = W { b: vec![] };
    for a in args {
        body.put(a);
    }
    let sig: String = args.iter().map(V::sig).collect();
    let field = |code: u8, v: V| V::Struct(vec![V::Byte(code), V::Variant(Box::new(v))]);
    let mut fields = vec![
        field(1, V::Obj(path.into())),
        field(2, V::Str(iface.into())),
        field(3, V::Str(member.into())),
        field(6, V::Str(dest.into())),
    ];
    if !sig.is_empty() {
        fields.push(field(8, V::Sig(sig)));
    }
    let mut w = W {
        b: vec![b'l', 1, 0, 1],
    };
    w.u32(body.b.len() as u32);
    w.u32(serial);
    w.put(&V::Array("(yv)".into(), fields));
    w.pad(8);
    w.b.extend_from_slice(&body.b);
    w.b
}

fn parse_msg(head: &[u8; 16], rest: &[u8]) -> Result<Msg, Error> {
    let le = head[0] == b'l';
    let mut all = head.to_vec();
    all.extend_from_slice(rest);
    let mut r = R { b: &all, p: 12, le };
    let fields = r.get(b"a(yv)", 0)?;
    r.align(8);
    let mut m = Msg {
        ty: head[1],
        reply_serial: None,
        path: None,
        interface: None,
        member: None,
        error: None,
        body: vec![],
    };
    let mut sig = String::new();
    for f in fields.items() {
        let [V::Byte(code), V::Variant(v)] = f.items() else {
            continue;
        };
        match (code, v.as_ref()) {
            (1, V::Obj(s)) => m.path = Some(s.clone()),
            (2, V::Str(s)) => m.interface = Some(s.clone()),
            (3, V::Str(s)) => m.member = Some(s.clone()),
            (4, V::Str(s)) => m.error = Some(s.clone()),
            (5, V::U32(s)) => m.reply_serial = Some(*s),
            (8, V::Sig(s)) => sig = s.clone(),
            _ => {}
        }
    }
    m.body = r.all(&sig)?;
    Ok(m)
}

// ── Connection ──

/// The socket named by a D-Bus address (`unix:path=` or `unix:abstract=`).
fn connect_address(addr: &[u8]) -> io::Result<UnixStream> {
    let text = String::from_utf8_lossy(addr);
    for one in text.split(';') {
        let Some(params) = one.strip_prefix("unix:") else {
            continue;
        };
        for kv in params.split(',') {
            if let Some(p) = kv.strip_prefix("path=") {
                return UnixStream::connect(unescape(p));
            }
            #[cfg(target_os = "linux")]
            if let Some(name) = kv.strip_prefix("abstract=") {
                use std::os::linux::net::SocketAddrExt;
                let a =
                    std::os::unix::net::SocketAddr::from_abstract_name(unescape(name).as_bytes())?;
                return UnixStream::connect_addr(&a);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no usable unix address in DBUS_SESSION_BUS_ADDRESS",
    ))
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(Ok(v)) = s.get(i + 1..i + 3).map(|h| u8::from_str_radix(h, 16))
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub struct Client {
    s: UnixStream,
    serial: u32,
    session: String,
}

impl Client {
    /// Connect to the session bus at `address` (the inherited `DBUS_SESSION_BUS_ADDRESS`), or
    /// `/run/user/<uid>/bus` when unset, and open a `plain` Secret Service session.
    // @spec CRED-SRC-005, CLI-SEC-003
    pub fn connect(address: Option<&OsStr>) -> Result<Client, Error> {
        // SAFETY: getuid has no failure mode.
        let uid = unsafe { libc::getuid() };
        let fallback = format!("unix:path=/run/user/{uid}/bus");
        let addr = address
            .map(|a| a.as_bytes().to_vec())
            .unwrap_or_else(|| fallback.into_bytes());
        let mut s = connect_address(&addr)
            .map_err(|e| Error::Unavailable(format!("no session D-Bus ({e})")))?;
        s.set_read_timeout(Some(CALL_WAIT)).map_err(other)?;
        // SASL EXTERNAL with our uid.
        let hex: String = uid
            .to_string()
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        s.write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())
            .map_err(other)?;
        let line = read_line(&mut s)?;
        if !line.starts_with("OK ") {
            return Err(Error::Unavailable(format!(
                "D-Bus authentication refused: {}",
                line.trim()
            )));
        }
        s.write_all(b"BEGIN\r\n").map_err(other)?;
        let mut c = Client {
            s,
            serial: 0,
            session: String::new(),
        };
        c.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            &[],
        )?;
        let r = c
            .call(
                DEST,
                SERVICE_PATH,
                SERVICE_IFACE,
                "OpenSession",
                &[
                    V::Str("plain".into()),
                    V::Variant(Box::new(V::Str(String::new()))),
                ],
            )
            .map_err(|e| match e {
                Error::Other(m) if m.contains("ServiceUnknown") || m.contains("NameHasNoOwner") => {
                    Error::Unavailable("no provider owns org.freedesktop.secrets".into())
                }
                e => e,
            })?;
        c.session = r
            .get(1)
            .and_then(V::as_str)
            .ok_or_else(|| other("bad OpenSession reply"))?
            .to_string();
        Ok(c)
    }

    fn send(
        &mut self,
        path: &str,
        dest: &str,
        iface: &str,
        member: &str,
        args: &[V],
    ) -> Result<u32, Error> {
        self.serial += 1;
        let b = call_bytes(self.serial, dest, path, iface, member, args);
        self.s.write_all(&b).map_err(other)?;
        Ok(self.serial)
    }

    fn recv(&mut self) -> Result<Msg, Error> {
        let mut head = [0u8; 16];
        self.s.read_exact(&mut head).map_err(other)?;
        let le = head[0] == b'l';
        let num = |b: &[u8]| {
            let a: [u8; 4] = b.try_into().expect("4 bytes");
            (if le {
                u32::from_le_bytes(a)
            } else {
                u32::from_be_bytes(a)
            }) as usize
        };
        let body_len = num(&head[4..8]);
        let fields_len = num(&head[12..16]);
        let rest_len = (16 + fields_len).div_ceil(8) * 8 - 16 + body_len;
        if rest_len > 64 * 1024 * 1024 {
            return Err(other("message too large"));
        }
        let mut rest = vec![0u8; rest_len];
        self.s.read_exact(&mut rest).map_err(other)?;
        parse_msg(&head, &rest)
    }

    fn call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        args: &[V],
    ) -> Result<Vec<V>, Error> {
        let serial = self.send(path, dest, iface, member, args)?;
        loop {
            let m = self.recv()?;
            if m.reply_serial != Some(serial) {
                continue;
            }
            if m.ty == 3 {
                let name = m.error.unwrap_or_default();
                let text = m.body.first().and_then(V::as_str).unwrap_or("").to_string();
                if name.ends_with("NoSuchObject") {
                    return Err(Error::NotFound);
                }
                return Err(Error::Other(format!("{name}: {text}")));
            }
            return Ok(m.body);
        }
    }

    fn secret_call(
        &mut self,
        path: &str,
        iface: &str,
        member: &str,
        args: &[V],
    ) -> Result<Vec<V>, Error> {
        self.call(DEST, path, iface, member, args)
    }

    /// Run a provider prompt (`/` means none) and return its result.
    fn prompt(&mut self, path: &str) -> Result<Option<V>, Error> {
        if path == "/" {
            return Ok(None);
        }
        let rule =
            format!("type='signal',interface='{PROMPT_IFACE}',member='Completed',path='{path}'");
        self.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "AddMatch",
            &[V::Str(rule)],
        )?;
        self.secret_call(path, PROMPT_IFACE, "Prompt", &[V::Str(String::new())])?;
        self.s.set_read_timeout(Some(PROMPT_WAIT)).map_err(other)?;
        let out = loop {
            let m = self.recv();
            let m = match m {
                Ok(m) => m,
                Err(e) => break Err(e),
            };
            if m.ty == 4
                && m.member.as_deref() == Some("Completed")
                && m.path.as_deref() == Some(path)
            {
                break match m.body.as_slice() {
                    [V::Bool(true), ..] => Err(Error::Dismissed),
                    [_, V::Variant(v)] => Ok(Some((**v).clone())),
                    _ => Ok(None),
                };
            }
        };
        let _ = self.s.set_read_timeout(Some(CALL_WAIT));
        out
    }

    fn attrs(service: &str, account: &str) -> V {
        V::Array(
            "{ss}".into(),
            [("service", service), ("account", account)]
                .iter()
                .map(|(k, v)| V::Dict(Box::new(V::Str((*k).into())), Box::new(V::Str((*v).into()))))
                .collect(),
        )
    }

    /// Items matching the attributes, unlocking locked ones (which may prompt).
    fn search(&mut self, service: &str, account: &str) -> Result<Vec<String>, Error> {
        let r = self.secret_call(
            SERVICE_PATH,
            SERVICE_IFACE,
            "SearchItems",
            &[Self::attrs(service, account)],
        )?;
        let objs = |v: Option<&V>| -> Vec<String> {
            v.map(|v| {
                v.items()
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
        };
        let mut found = objs(r.first());
        let locked = objs(r.get(1));
        if !locked.is_empty() {
            found.extend(self.unlock(&locked)?);
        }
        Ok(found)
    }

    fn unlock(&mut self, objects: &[String]) -> Result<Vec<String>, Error> {
        let arg = V::Array(
            "o".into(),
            objects.iter().map(|o| V::Obj(o.clone())).collect(),
        );
        let r = self.secret_call(SERVICE_PATH, SERVICE_IFACE, "Unlock", &[arg])?;
        let mut done: Vec<String> = r
            .first()
            .map(|v| {
                v.items()
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(p) = r.get(1).and_then(V::as_str).map(str::to_string)
            && let Some(v) = self.prompt(&p)?
        {
            done.extend(
                v.items()
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string)),
            );
        }
        Ok(done)
    }

    /// Read the secret of the item with attributes `service`/`account`.
    pub fn read(&mut self, service: &str, account: &str) -> Result<Vec<u8>, Error> {
        let items = self.search(service, account)?;
        let item = items.first().ok_or(Error::NotFound)?.clone();
        let session = V::Obj(self.session.clone());
        let r = self.secret_call(&item, ITEM_IFACE, "GetSecret", &[session])?;
        // (o session, ay parameters, ay value, s content_type)
        r.first()
            .and_then(|s| s.items().get(2))
            .and_then(V::as_bytes)
            .ok_or_else(|| other("bad GetSecret reply"))
    }

    /// The default collection, created (with a provider prompt) when the keyring has none.
    fn default_collection(&mut self) -> Result<String, Error> {
        let r = self.secret_call(
            SERVICE_PATH,
            SERVICE_IFACE,
            "ReadAlias",
            &[V::Str("default".into())],
        )?;
        let path = r.first().and_then(V::as_str).unwrap_or("/").to_string();
        if path != "/" {
            return Ok(path);
        }
        let props = V::Array(
            "{sv}".into(),
            vec![V::Dict(
                Box::new(V::Str(format!("{COLLECTION_IFACE}.Label"))),
                Box::new(V::Variant(Box::new(V::Str("Login".into())))),
            )],
        );
        let r = self.secret_call(
            SERVICE_PATH,
            SERVICE_IFACE,
            "CreateCollection",
            &[props, V::Str("default".into())],
        )?;
        let made = r.first().and_then(V::as_str).unwrap_or("/").to_string();
        if made != "/" {
            return Ok(made);
        }
        let p = r.get(1).and_then(V::as_str).unwrap_or("/").to_string();
        match self.prompt(&p)? {
            Some(V::Obj(o)) if o != "/" => Ok(o),
            _ => Err(other("no default collection")),
        }
    }

    /// Store `value` under `service`/`account` in the default collection, replacing a match.
    // @spec CLI-SEC-003
    pub fn store(
        &mut self,
        label: &str,
        service: &str,
        account: &str,
        value: &[u8],
    ) -> Result<(), Error> {
        let coll = self.default_collection()?;
        self.unlock(std::slice::from_ref(&coll))?;
        let prop = |k: &str, v: V| {
            V::Dict(
                Box::new(V::Str(format!("{ITEM_IFACE}.{k}"))),
                Box::new(V::Variant(Box::new(v))),
            )
        };
        let props = V::Array(
            "{sv}".into(),
            vec![
                prop("Label", V::Str(label.into())),
                prop("Attributes", Self::attrs(service, account)),
            ],
        );
        let secret = V::Struct(vec![
            V::Obj(self.session.clone()),
            V::bytes(&[]),
            V::bytes(value),
            V::Str("text/plain".into()),
        ]);
        let r = self.secret_call(
            &coll,
            COLLECTION_IFACE,
            "CreateItem",
            &[props, secret, V::Bool(true)],
        )?;
        if r.first().and_then(V::as_str).unwrap_or("/") == "/" {
            let p = r.get(1).and_then(V::as_str).unwrap_or("/").to_string();
            self.prompt(&p)?;
        }
        Ok(())
    }

    /// Delete every item matching `service`/`account`; `NotFound` when there is none.
    // @spec CLI-SEC-006
    pub fn delete(&mut self, service: &str, account: &str) -> Result<(), Error> {
        let items = self.search(service, account)?;
        if items.is_empty() {
            return Err(Error::NotFound);
        }
        for item in items {
            let r = self.secret_call(&item, ITEM_IFACE, "Delete", &[])?;
            if let Some(p) = r.first().and_then(V::as_str).map(str::to_string) {
                self.prompt(&p)?;
            }
        }
        Ok(())
    }
}

fn read_line(s: &mut UnixStream) -> Result<String, Error> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < 4096 {
        s.read_exact(&mut b).map_err(other)?;
        out.push(b[0]);
        if out.ends_with(b"\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marshal_round_trip() {
        let v = vec![
            V::Str("plain".into()),
            V::Variant(Box::new(V::Str(String::new()))),
            Client::attrs("muzzle", "gh"),
            V::Struct(vec![
                V::Obj("/s/1".into()),
                V::bytes(&[]),
                V::bytes(b"tok"),
                V::Str("text/plain".into()),
            ]),
            V::Bool(true),
        ];
        let mut w = W { b: vec![] };
        for x in &v {
            w.put(x);
        }
        let sig: String = v.iter().map(V::sig).collect();
        assert_eq!(sig, "sva{ss}(oayays)b");
        let mut r = R {
            b: &w.b,
            p: 0,
            le: true,
        };
        assert_eq!(r.all(&sig).unwrap(), v);
    }

    #[test]
    fn message_round_trip() {
        let b = call_bytes(
            7,
            DEST,
            SERVICE_PATH,
            SERVICE_IFACE,
            "SearchItems",
            &[Client::attrs("a", "b")],
        );
        let head: [u8; 16] = b[..16].try_into().unwrap();
        let m = parse_msg(&head, &b[16..]).unwrap();
        assert_eq!(m.member.as_deref(), Some("SearchItems"));
        assert_eq!(m.path.as_deref(), Some(SERVICE_PATH));
        assert_eq!(m.body, vec![Client::attrs("a", "b")]);
    }

    #[test]
    fn address_unescape() {
        assert_eq!(unescape("/run/user/1000/b%75s"), "/run/user/1000/bus");
    }
}
