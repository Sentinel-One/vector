use std::net::SocketAddr;

use warp::Filter as _;

/// Serves an SQS queue that always holds one message with `message` as its body, and answers any
/// `GET` (fetching an S3 object) with `object`.
pub async fn serve_one_message(message: &str, object: &'static str) -> SocketAddr {
    let received = serde_json::json!({
        "Messages": [{"MessageId": "foo", "ReceiptHandle": "bar", "Body": message}]
    })
    .to_string();
    let sqs = warp::post()
        .and(warp::header::<String>("x-amz-target"))
        .map(move |operation: String| {
            if operation.ends_with(".ReceiveMessage") {
                received.clone()
            } else {
                "{}".to_string()
            }
        });
    let s3 = warp::get().map(move || object);

    let address = super::next_addr();
    tokio::spawn(warp::serve(sqs.or(s3)).run(address));
    super::wait_for_tcp(address).await;
    address
}
