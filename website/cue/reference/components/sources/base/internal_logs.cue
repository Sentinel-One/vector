package metadata

base: components: sources: internal_logs: configuration: {
	disable_console_logs: {
		description: """
			Stops Vector writing its own logs to the console while this source is running.

			Use this when this source already ships Vector's logs, so they aren't shipped twice.
			It affects the whole process, not just this source. The console stays on until the
			topology has started, so configuration and startup errors are still shown, and comes
			back on when this source stops: at shutdown, when a reload removes it, or if it fails.

			Logs written while the console is muted reach only this source. Keep `drain_timeout`
			above `0`, so the logs from just before shutdown (such as "Vector has stopped." or the
			error from a component that crashed) are still sent.
			"""
		required: false
		type: bool: default: false
	}
	drain_timeout: {
		description: """
			How long, in seconds, this source keeps sending the logs already waiting in its queue
			once Vector starts shutting down.

			Sending stops as soon as the queue is empty, so this is only an upper bound. It keeps logs
			from just before shutdown, such as "Vector has stopped." or the error from a component that
			crashed right after startup. Set to `0` to stop at once and drop any queued logs.
			"""
		required: false
		type: float: {
			default: 0.5
			examples: [5.0, 0.5]
			unit: "seconds"
		}
	}
	host_key: {
		description: """
			Overrides the name of the log field used to add the current hostname to each event.

			By default, the [global `log_schema.host_key` option][global_host_key] is used.

			Set to `""` to suppress this key.

			[global_host_key]: https://vector.dev/docs/reference/configuration/global-options/#log_schema.host_key
			"""
		required: false
		type: string: {}
	}
	pid_key: {
		description: """
			Overrides the name of the log field used to add the current process ID to each event.

			By default, `"pid"` is used.

			Set to `""` to suppress this key.
			"""
		required: false
		type: string: default: "pid"
	}
}
