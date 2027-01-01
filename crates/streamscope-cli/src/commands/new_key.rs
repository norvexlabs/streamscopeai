//! Each gateway process reads its configuration again every two seconds, and knows a key just
//! made from then on. `ssai provision` says that the tools work only once they all had the
//! time to: a tool started at once would be refused with "invalid API key".

use std::time::Duration;
use tokio::time::Instant;

/// The two seconds, and the time to read.
const READ_AGAIN: Duration = Duration::from_secs(3);

/// Wait until the gateway had the time to learn the last key made, at `made`. No key: no wait.
pub async fn wait(made: Option<Instant>) {
    if let Some(made) = made {
        tokio::time::sleep_until(made + READ_AGAIN).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_what_is_left_after_a_new_key_is_waited_for() {
        let start = Instant::now();
        wait(None).await;
        wait(start.checked_sub(READ_AGAIN)).await;
        assert!(start.elapsed() < Duration::from_millis(500), "nothing was left to wait for");
        wait(start.checked_sub(READ_AGAIN - Duration::from_millis(600))).await;
        assert!(start.elapsed() >= Duration::from_millis(600));
    }
}
