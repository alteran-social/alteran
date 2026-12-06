package cuenv

env: {
	environment: test: {
		REFRESH_TOKEN: "access-secret"
		PDS_DID: "did:example:test"
		PDS_HANDLE: "test"
		REFRESH_TOKEN_SECRET: "refresh-secret"
		PDS_OAUTH_CLIENT_HOSTS: "client.example"
		USER_PASSWORD: "pwd"
		// Optional: REPO_KEM_KEY (32-byte P-256 private scalar as 64-char hex or base64 for #atproto_kem)
	}
}

tasks: {
	test: {
		command: "printenv"
	}
}
