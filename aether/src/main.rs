#![recursion_limit = "256"]

use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let workers = aether::sysprofile::tokio_worker_threads();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(4 * 1024 * 1024)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };
    // Spawn on a 4 MiB worker thread so large async state machines never run on Windows'
    // 1 MiB default main-thread stack.
    let result = runtime.block_on(async {
        match tokio::spawn(aether::run()).await {
            Ok(res) => res,
            Err(join_err) => Err(aether::error::AetherError::Other(format!(
                "runtime task failed: {join_err}"
            ))),
        }
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", error.detail());
            ExitCode::from(error.exit_code())
        }
    }
}
