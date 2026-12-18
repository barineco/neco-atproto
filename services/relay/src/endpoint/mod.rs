pub mod get_host_status;
pub mod list_hosts;

#[cfg(test)]
mod tests {
    use crate::BgsBuilder;
    use neco_atproto_server_core::json::JsonValueExt;
    use necoherence::exact_json::JsonValue;
    use reqwest::StatusCode;
    use tokio::time::{sleep, Duration};

    struct TestServer {
        base_url: String,
        client: reqwest::Client,
        _task: std::thread::JoinHandle<()>,
    }

    async fn spawn_app(builder: &BgsBuilder) -> TestServer {
        let app = builder.build_app();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test port");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);

        let task = std::thread::spawn(move || {
            let _ = app.serve(addr, crate::stderr_connection_failure_sink());
        });

        let client = reqwest::Client::new();
        let base_url = format!("http://{addr}");
        for _ in 0..20 {
            if client
                .get(format!("{base_url}/xrpc/com.atproto.sync.listHosts"))
                .send()
                .await
                .is_ok()
            {
                return TestServer {
                    base_url,
                    client,
                    _task: task,
                };
            }
            sleep(Duration::from_millis(20)).await;
        }

        panic!("test server did not start");
    }

    async fn body_json(resp: reqwest::Response) -> JsonValue {
        let bytes = resp.bytes().await.expect("response bytes");
        let text = std::str::from_utf8(&bytes).expect("utf8 body");
        necoherence::exact_json::parse_json_text(text).expect("json body")
    }

    #[tokio::test]
    async fn handler_routes_return_registered_hosts() {
        let server = spawn_app(
            &BgsBuilder::new(crate::test_request())
                .with_host("https://pds.alpha.test", "did:plc:alpha123")
                .with_host("https://pds.beta.test", "did:plc:beta123"),
        )
        .await;

        let list = server
            .client
            .get(format!(
                "{}/xrpc/com.atproto.sync.listHosts",
                server.base_url
            ))
            .send()
            .await
            .expect("listHosts response");
        assert_eq!(list.status(), StatusCode::OK);
        let list_json = body_json(list).await;

        let hosts = list_json
            .get("hosts")
            .and_then(|value| value.as_array())
            .expect("hosts array");
        assert_eq!(hosts.len(), 2);
        assert_eq!(
            hosts[0].get("hostname").and_then(|value| value.as_str()),
            Some("https://pds.alpha.test")
        );
        assert_eq!(
            hosts[0].get("status").and_then(|value| value.as_str()),
            Some("active")
        );

        let status = server
            .client
            .get(format!(
                "{}/xrpc/com.atproto.sync.getHostStatus?hostname=https://pds.beta.test",
                server.base_url
            ))
            .send()
            .await
            .expect("getHostStatus response");
        assert_eq!(status.status(), StatusCode::OK);
        let status_json = body_json(status).await;

        assert_eq!(
            status_json.get("hostname").and_then(|value| value.as_str()),
            Some("https://pds.beta.test")
        );
        assert_eq!(
            status_json.get("status").and_then(|value| value.as_str()),
            Some("active")
        );
    }

    #[tokio::test]
    async fn get_host_status_decodes_percent_encoded_hostname() {
        let server = spawn_app(
            &BgsBuilder::new(crate::test_request())
                .with_host("https://pds.beta.test", "did:plc:beta123"),
        )
        .await;

        let status = server
            .client
            .get(format!(
                "{}/xrpc/com.atproto.sync.getHostStatus?hostname=https%3A%2F%2Fpds.beta.test",
                server.base_url
            ))
            .send()
            .await
            .expect("getHostStatus response");
        assert_eq!(status.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn list_hosts_rejects_invalid_limit() {
        let server = spawn_app(&BgsBuilder::new(crate::test_request())).await;

        let list = server
            .client
            .get(format!(
                "{}/xrpc/com.atproto.sync.listHosts?limit=abc",
                server.base_url
            ))
            .send()
            .await
            .expect("listHosts response");
        assert_eq!(list.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn list_hosts_accepts_numeric_limit() {
        let server = spawn_app(
            &BgsBuilder::new(crate::test_request())
                .with_host("https://pds.alpha.test", "did:plc:alpha123"),
        )
        .await;

        let list = server
            .client
            .get(format!(
                "{}/xrpc/com.atproto.sync.listHosts?limit=10",
                server.base_url
            ))
            .send()
            .await
            .expect("listHosts response");
        assert_eq!(list.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn list_hosts_accepts_string_cursor() {
        let server = spawn_app(&BgsBuilder::new(crate::test_request())).await;

        let list = server
            .client
            .get(format!(
                "{}/xrpc/com.atproto.sync.listHosts?cursor=10",
                server.base_url
            ))
            .send()
            .await
            .expect("listHosts response");
        assert_eq!(list.status(), StatusCode::OK);
    }
}
