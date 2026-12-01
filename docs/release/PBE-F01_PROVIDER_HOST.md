# PBE-F01 — Provider host CI recovery

The web-foundation workflow failed on [46244008267](https://github.com/Parsa-Emami/Keyhelix/actions/runs/46244008267) at the provider startup step. Its runner installed Podman 5.7.0, whereas the supported reference host requires Podman 4.9.3. Earlier build and Node checks passed; runtime acceptance did not run.

Pin the web runner to Ubuntu 24.04, consistent with the existing installed-release workflow and supported reference host, and check the exact provider version before the build. This does not relax the runtime version lock, skip browser or release tests, change providers, or republish the v1.0.0 tag. If the runner image changes again, this explicit preflight fails; obtain and verify a supported provider environment before proceeding.

Acceptance remains open until a fresh web-foundation run executes providers, browser, clean clone, release regression and package checksum verification on the exact candidate commit. Independent security review remains separate.
