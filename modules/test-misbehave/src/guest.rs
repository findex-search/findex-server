//! WebAssembly glue. The only module allowed unsafe code: `wit-bindgen`'s generated ABI glue.
#![allow(unsafe_code)]

/// Bindings generated from `wit/module.wit`.
#[allow(clippy::all, clippy::pedantic)]
mod bindings {
    wit_bindgen::generate!({
        world: "module",
        path: "../../wit",
        pub_export_macro: true,
        default_bindings_module: "crate::guest::bindings",
    });
}

use bindings::Guest;
use bindings::findex::module::host;
use bindings::findex::module::types::{
    FieldError, HttpRequest, HttpResponse, Info, Setting, SettingKind, TcpOutput,
};

fn text(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
    }
}

struct Misbehave;

impl Guest for Misbehave {
    fn info() -> Info {
        Info {
            name: "test-misbehave".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Test only.".into(),
            author: String::new(),
            link: String::new(),
            http_routes: [
                "/test/ok",
                "/test/panic",
                "/test/loop",
                "/test/oom",
                "/test/sleep",
                "/test/caller",
                "/test/folders",
            ]
            .map(String::from)
            .to_vec(),
            folders: Some("Test: lists the first folder.".into()),
            tcp_listeners: Vec::new(),
            settings: vec![Setting {
                key: "greeting".into(),
                label: "Greeting".into(),
                help: "Returned by /test/ok. 13 is refused by validate.".into(),
                kind: SettingKind::Integer((0, 100)),
                default: "42".into(),
                group: "Test".into(),
                enabled_when: None,
            }],
        }
    }

    fn validate(settings: Vec<(String, String)>) -> Vec<FieldError> {
        settings
            .iter()
            .filter(|(k, v)| k == "greeting" && v == "13")
            .map(|(k, _)| FieldError {
                key: k.clone(),
                message: "unlucky".into(),
            })
            .collect()
    }

    fn handle_http(req: HttpRequest) -> HttpResponse {
        match req.path.as_str() {
            "/test/ok" => text(200, &host::setting("greeting").unwrap_or_default()),
            "/test/panic" => panic!("asked to panic"),
            "/test/sleep" => {
                std::thread::sleep(std::time::Duration::from_secs(u64::from(u32::MAX)));
                text(200, "woke up")
            }
            "/test/loop" => loop {
                std::hint::spin_loop();
            },
            "/test/oom" => {
                let mut hog: Vec<Vec<u8>> = Vec::new();
                loop {
                    hog.push(vec![1; 1 << 20]);
                }
            }
            "/test/caller" => match host::search(req.caller.unwrap_or(0) + 1000, &[]) {
                Ok(_) => text(200, "forged caller accepted"),
                Err(e) => text(403, &e),
            },
            "/test/folders" => {
                let list = |p: &str| {
                    std::fs::read_dir(p).map(|d| {
                        let mut names: Vec<String> = d
                            .filter_map(Result::ok)
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .collect();
                        names.sort();
                        names.join(",")
                    })
                };
                let write = std::fs::write("/folders/1/written", b"x").is_ok();
                let escape = list("/folders/1/../..").unwrap_or_default();
                match list("/folders/1") {
                    Ok(names) => {
                        let link = list("/folders/1/inner/out").unwrap_or_default();
                        text(
                            200,
                            &format!("{names}|write={write}|escape={escape}|link={link}"),
                        )
                    }
                    Err(e) => text(500, &e.to_string()),
                }
            }
            _ => text(404, ""),
        }
    }

    fn tcp_open(_: String) -> TcpOutput {
        TcpOutput {
            data: Vec::new(),
            close: true,
        }
    }

    fn tcp_receive(_: Vec<u8>) -> TcpOutput {
        Self::tcp_open(String::new())
    }
}

bindings::export!(Misbehave);
