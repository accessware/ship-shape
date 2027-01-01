use std::time::Duration;

use ureq::{Agent, config::Config};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn agent(global_timeout: Duration) -> Agent {
	build_agent(global_timeout, false)
}

pub fn https_agent(global_timeout: Duration) -> Agent {
	build_agent(global_timeout, true)
}

fn build_agent(global_timeout: Duration, https_only: bool) -> Agent {
	let config = Config::builder()
		.timeout_connect(Some(CONNECT_TIMEOUT))
		.timeout_global(Some(global_timeout))
		.https_only(https_only)
		.build();
	Agent::new_with_config(config)
}
