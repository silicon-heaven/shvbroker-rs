pub mod config;
pub mod logging;
pub mod shvnode;
pub mod brokerimpl;
mod peer;
mod tunnelnode;
#[cfg(unix)]
mod serial;
pub mod sql;

#[cfg(test)]
mod test;

pub mod spawn {
    use log::error;
    use std::future::Future;

    pub fn spawn_and_log_error<F>(ex: &smol::Executor<'static>, fut: F) -> smol::Task<()>
    where
        F: Future<Output = shvrpc::Result<()>> + Send + 'static,
    {
        ex.spawn(async move {
            if let Err(e) = fut.await {
                error!("Task finished with error: {e}");
            }
        })
    }
}

fn cut_prefix(shv_path: &str, prefix: &str) -> Option<String> {
    #[expect(clippy::string_slice, reason = "We expect ASCII strings")]
    if shv_path.starts_with(prefix) && (shv_path.len() == prefix.len() || shv_path[prefix.len() ..].starts_with('/')) {
        #[expect(clippy::string_slice, reason = "We expect ASCII strings")]
        let shv_path = &shv_path[prefix.len() ..];
        shv_path.strip_prefix('/')
            .or(Some(shv_path))
            .map(ToString::to_string)
    } else {
        None
    }
}
