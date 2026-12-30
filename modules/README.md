# External module installation

This repository folder contains guidance. Built-ins live under `src/angerona/modules`.
Use the active data directory shown by the running app to locate its `modules`
subdirectory. External Python is disabled by default. A loose Python file
does not enroll a capability.

Follow [Writing an Angerona Module](../docs/writing-modules.md) for the opt-in
setting, detached `<name>.angerona.json` manifest, source digest and publisher
approval. Inspect discovery errors before relying on coverage. During protected
startup the integrity gate can defer discovery. Granting trust permits Python
execution with the application's privileges.
