use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::sandbox::guard::{start, EgressPolicy};

/// A gateway of the test's own: it notes each request it is sent.
#[derive(Default)]
struct Gateway {
    seen: Mutex<Vec<String>>,
    /// Connections whose client went before the answer ended.
    left: AtomicUsize,
}

/// What `/slow` sends, a piece at a time, each after the test let it go.
type Pieces = Arc<tokio::sync::Semaphore>;

async fn gateway(pieces: Pieces) -> (Arc<Gateway>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let gateway = Arc::new(Gateway::default());
    let noted = gateway.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::spawn(one_connection(sock, noted.clone(), pieces.clone()));
        }
    });
    (gateway, origin)
}

/// Raw, so that what is asserted is what was on the wire.
async fn one_connection(sock: TcpStream, gateway: Arc<Gateway>, pieces: Pieces) {
    let mut sock = BufReader::new(sock);
    while let Some(head) = read_head(&mut sock).await {
        let value = |name: &str| field(&head, name);
        let mut body = 0;
        if let Some(n) = value("content-length") {
            let mut all = vec![0; n.parse().unwrap()];
            sock.read_exact(&mut all).await.unwrap();
            body = all.len();
        } else if value("transfer-encoding").is_some() {
            body = chunks(&mut sock).await.iter().map(Vec::len).sum();
        }
        let line = head.lines().next().unwrap().to_string();
        gateway.seen.lock().unwrap().push(format!("{head}body: {body}"));
        if line.contains("/slow") {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
            for i in 0..3 {
                let mut end = [0];
                let gone = tokio::select! {
                    go = pieces.acquire() => { go.unwrap().forget(); false }
                    n = sock.read(&mut end) => { assert_eq!(n.unwrap_or(0), 0); true }
                };
                if gone {
                    gateway.left.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                sock.write_all(format!("8\r\ndata: {i}\n\r\n").as_bytes()).await.unwrap();
            }
            sock.write_all(b"0\r\n\r\n").await.unwrap();
            continue;
        }
        let text = format!("answer to {}", line.split(' ').nth(1).unwrap());
        let status = if line.contains("/refused") { "403 Forbidden" } else { "200 OK" };
        let answer = format!("HTTP/1.1 {status}\r\nX-Kept: yes\r\nConnection: keep-alive, x-hop\r\nX-Hop: no\r\nContent-Length: {}\r\n\r\n{text}", text.len());
        sock.write_all(answer.as_bytes()).await.unwrap();
    }
}

async fn read_head(sock: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(sock.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap().trim_end_matches("\r\n").to_string() + "\r\n")
}

fn field(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).filter_map(|l| l.split_once(':')).find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string())
}

async fn one_chunk(sock: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut size = Vec::new();
    while !size.ends_with(b"\r\n") {
        size.push(sock.read_u8().await.unwrap());
    }
    let n = usize::from_str_radix(std::str::from_utf8(&size).unwrap().trim(), 16).unwrap();
    let mut chunk = vec![0; n + 2];
    sock.read_exact(&mut chunk).await.unwrap();
    chunk.truncate(n);
    chunk
}

async fn chunks(sock: &mut (impl AsyncRead + Unpin)) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let chunk = one_chunk(sock).await;
        if chunk.is_empty() {
            return all;
        }
        all.push(chunk);
    }
}

async fn answer_of(sock: &mut (impl AsyncRead + Unpin)) -> (String, String) {
    let head = read_head(sock).await.expect("an answer");
    let body = match field(&head, "content-length") {
        Some(n) => {
            let mut body = vec![0; n.parse().unwrap()];
            sock.read_exact(&mut body).await.unwrap();
            body
        }
        None => chunks(sock).await.concat(),
    };
    (head, String::from_utf8(body).unwrap())
}

/// A guard whose run holds `vk-file`, exchanged for each of `keys` in turn.
async fn guard(origin: &str, keys: &[&str]) -> crate::sandbox::guard::Guard {
    let pass = |written: &str, keys: &[&str]| Pass {
        written: written.into(),
        origin: origin.into(),
        keys: RunKeys::listed(keys),
        http: http_to(origin, origin, &[]).unwrap(),
    };
    start(EgressPolicy { passes: vec![pass("vk-tool", &["rk-tool"]), pass("vk-file", keys)], ..EgressPolicy::default() }, false).await.unwrap()
}

/// The two ways a client asks a proxy for a plain HTTP address.
#[derive(Clone, Copy, Debug)]
enum Form {
    Absolute,
    Tunnel,
}

async fn open(guard: &crate::sandbox::guard::Guard, form: Form) -> BufReader<TcpStream> {
    let mut sock = BufReader::new(TcpStream::connect(("127.0.0.1", guard.port)).await.unwrap());
    if matches!(form, Form::Tunnel) {
        sock.write_all(b"CONNECT gateway.ssai.invalid:80 HTTP/1.1\r\nHost: gateway.ssai.invalid:80\r\n\r\n").await.unwrap();
        assert!(read_head(&mut sock).await.unwrap().starts_with("HTTP/1.1 200"));
    }
    sock
}

fn asked(form: Form, method: &str, path: &str, more: &str) -> String {
    let at = if matches!(form, Form::Absolute) { "http://gateway.ssai.invalid" } else { "" };
    format!("{method} {at}{path} HTTP/1.1\r\nHost: gateway.ssai.invalid\r\n{more}\r\n")
}

#[tokio::test]
async fn a_request_reaches_the_gateway_with_the_runs_key_and_is_otherwise_the_clients() {
    for form in [Form::Absolute, Form::Tunnel] {
        let (gateway, origin) = gateway(Pieces::new(tokio::sync::Semaphore::new(0))).await;
        let guard = guard(&origin, &["rk-run"]).await;
        let mut sock = open(&guard, form).await;
        let more = "Authorization: Bearer the-persons-own\r\nX-Api-Key: theirs\r\nConnection: keep-alive, X-Once\r\nX-Once: 1\r\n\
                    Proxy-Authorization: Basic x\r\nContent-Length: 5\r\n";
        sock.write_all((asked(form, "POST", "/fwd/vk-file/v1/responses?a=%2F&b=vk-file", more) + "hello").as_bytes()).await.unwrap();
        let (head, body) = answer_of(&mut sock).await;
        assert_eq!(body, "answer to /fwd/rk-run/v1/responses?a=%2F&b=vk-file", "{form:?}");
        assert!(head.starts_with("HTTP/1.1 200") && field(&head, "x-kept").is_some() && field(&head, "x-hop").is_none(), "{head}");
        let seen = gateway.seen.lock().unwrap().join("");
        assert_eq!(field(&seen, "host"), origin.strip_prefix("http://").map(String::from), "{seen}");
        assert_eq!(field(&seen, "authorization").as_deref(), Some("Bearer the-persons-own"));
        assert_eq!(field(&seen, "x-api-key").as_deref(), Some("theirs"));
        assert!(seen.ends_with("body: 5") && field(&seen, "x-once").is_none() && field(&seen, "proxy-authorization").is_none(), "{seen}");
    }
}

/// Every route of the mount alike: models, the vendor's own, an MCP server.
#[tokio::test]
async fn several_requests_on_one_connection_are_each_exchanged_and_renewed() {
    let (gateway, origin) = gateway(Pieces::new(tokio::sync::Semaphore::new(0))).await;
    let guard = guard(&origin, &["rk-1", "rk-2", "rk-3"]).await;
    let mut sock = open(&guard, Form::Tunnel).await;
    for (path, exchanged) in [
        ("/fwd/vk-file/v1/models", "/fwd/rk-1/v1/models"),
        ("/fwd/vk-file/vendor/chatgpt/backend-api/wham/usage", "/fwd/rk-2/vendor/chatgpt/backend-api/wham/usage"),
        ("/fwd/vk-file/mcp/docs", "/fwd/rk-3/mcp/docs"),
        ("/fwd/vk-tool/refused", "/fwd/rk-tool/refused"),
    ] {
        sock.write_all(asked(Form::Tunnel, "GET", path, "").as_bytes()).await.unwrap();
        let (head, body) = answer_of(&mut sock).await;
        assert_eq!(body, format!("answer to {exchanged}"));
        assert_eq!(head.starts_with("HTTP/1.1 403"), path.ends_with("refused"), "the gateway's own answer: {head}");
    }
    assert_eq!(gateway.seen.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn an_answer_arrives_piece_by_piece_and_one_the_client_leaves_is_ended() {
    let pieces = Pieces::new(tokio::sync::Semaphore::new(0));
    let (gateway, origin) = gateway(pieces.clone()).await;
    let guard = guard(&origin, &["rk-run"]).await;
    for form in [Form::Absolute, Form::Tunnel] {
        let mut sock = open(&guard, form).await;
        sock.write_all(asked(form, "GET", "/fwd/vk-file/slow", "").as_bytes()).await.unwrap();
        assert!(read_head(&mut sock).await.unwrap().starts_with("HTTP/1.1 200"));
        for i in 0..3 {
            // The next piece is held until this one was read.
            pieces.add_permits(1);
            let piece = tokio::time::timeout(Duration::from_secs(10), one_chunk(&mut sock)).await.expect("held back");
            assert_eq!(piece, format!("data: {i}\n").as_bytes(), "{form:?}");
        }
        assert!(one_chunk(&mut sock).await.is_empty());
    }
    let mut sock = open(&guard, Form::Tunnel).await;
    sock.write_all(asked(Form::Tunnel, "GET", "/fwd/vk-file/slow", "").as_bytes()).await.unwrap();
    read_head(&mut sock).await.unwrap();
    drop(sock);
    tokio::time::timeout(Duration::from_secs(10), async {
        while gateway.left.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the gateway still works for a client that left");
}

#[tokio::test]
async fn a_long_head_and_a_large_body_pass() {
    let (gateway, origin) = gateway(Pieces::new(tokio::sync::Semaphore::new(0))).await;
    let guard = guard(&origin, &["rk-run"]).await;
    const LARGE: usize = 10 << 20;
    for form in [Form::Absolute, Form::Tunnel] {
        // A stated length, then a body sent in chunks.
        for stated in [true, false] {
            let length = if stated { format!("Content-Length: {LARGE}\r\n") } else { "Transfer-Encoding: chunked\r\n".into() };
            let mut sock = open(&guard, form).await;
            let more = format!("Authorization: Bearer {}\r\n{length}", "t".repeat(40 << 10));
            sock.write_all(asked(form, "POST", "/fwd/vk-file/v1/messages", &more).as_bytes()).await.unwrap();
            if stated {
                sock.write_all(&vec![b'x'; LARGE]).await.unwrap();
            } else {
                for _ in 0..10 {
                    sock.write_all(format!("{:x}\r\n", LARGE / 10).as_bytes()).await.unwrap();
                    sock.write_all(&vec![b'x'; LARGE / 10]).await.unwrap();
                    sock.write_all(b"\r\n").await.unwrap();
                }
                sock.write_all(b"0\r\n\r\n").await.unwrap();
            }
            assert!(answer_of(&mut sock).await.0.starts_with("HTTP/1.1 200"), "{form:?}");
            let want = if stated { LARGE } else { LARGE / 10 * 10 };
            assert!(gateway.seen.lock().unwrap().pop().unwrap().ends_with(&format!("body: {want}")));
        }
    }
}

/// Nothing but a key of this run is exchanged, and nothing is sent for the rest.
#[tokio::test]
async fn any_other_path_key_or_host_is_refused_and_sent_nowhere() {
    let (gateway, origin) = gateway(Pieces::new(tokio::sync::Semaphore::new(0))).await;
    let guard = guard(&origin, &["rk-run"]).await;
    for path in ["/fwd/vk-other/v1/models", "/fwd/vk-fil/v1", "/fwd/vk-file2/v1", "/fwd/VK-FILE/v1", "/fwd//vk-file/v1", "/v1/models", "/", "/fwd/", "/x/fwd/vk-file/v1"] {
        for form in [Form::Absolute, Form::Tunnel] {
            let mut sock = open(&guard, form).await;
            sock.write_all(asked(form, "GET", path, "").as_bytes()).await.unwrap();
            let (head, body) = answer_of(&mut sock).await;
            assert!(head.starts_with("HTTP/1.1 403") && body.contains("ssai sync"), "{path}: {head}{body}");
        }
    }
    // TLS to the name, and the name on another port, are the policy's to refuse.
    for target in ["gateway.ssai.invalid:443", "gateway.ssai.invalid:8080", "x.gateway.ssai.invalid:80"] {
        let mut sock = TcpStream::connect(("127.0.0.1", guard.port)).await.unwrap();
        sock.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        assert!(read_head(&mut sock).await.unwrap().starts_with("HTTP/1.1 403"), "{target}");
    }
    assert!(gateway.seen.lock().unwrap().is_empty());
}

/// A second request on a proxy connection may be for another host: it is
/// never taken for one of the gateway's.
#[tokio::test]
async fn a_proxy_connection_carries_one_request() {
    let (gateway, origin) = gateway(Pieces::new(tokio::sync::Semaphore::new(0))).await;
    let guard = guard(&origin, &["rk-run"]).await;
    let mut sock = open(&guard, Form::Absolute).await;
    let second = "GET http://elsewhere.example.com/fwd/vk-file/v1 HTTP/1.1\r\nHost: elsewhere.example.com\r\n\r\n";
    sock.write_all((asked(Form::Absolute, "GET", "/fwd/vk-file/v1/models", "") + second).as_bytes()).await.unwrap();
    assert!(answer_of(&mut sock).await.0.contains("connection: close"));
    assert!(read_head(&mut sock).await.is_none());
    assert_eq!(gateway.seen.lock().unwrap().len(), 1);
}

/// What the developer reads, without the key of either address.
#[tokio::test]
async fn a_key_the_run_cannot_have_and_a_gateway_that_is_away_are_said() {
    let (gateway, origin) = gateway(Pieces::new(tokio::sync::Semaphore::new(0))).await;
    let refused = guard(&origin, &[]).await;
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let away = guard(&format!("http://{closed}"), &["rk-run"]).await;
    for (guard, status, text) in [(&refused, "503", "the gateway refused"), (&away, "502", "did not answer")] {
        let mut sock = open(guard, Form::Tunnel).await;
        sock.write_all(asked(Form::Tunnel, "GET", "/fwd/vk-file/v1/models", "").as_bytes()).await.unwrap();
        let (head, body) = answer_of(&mut sock).await;
        assert!(head.contains(status) && body.contains(text), "{head}{body}");
        assert!(!body.contains("rk-run") && !body.contains("vk-file"), "{body}");
    }
    assert!(gateway.seen.lock().unwrap().is_empty());
    assert!(!format!("{:?}", Pass { written: "vk-file".into(), origin, keys: RunKeys::parent("vk-file".into(), None), http: reqwest::Client::new() }).contains("vk-"));
}
