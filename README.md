# Network-Experiment-and-Research
An all-in-one network research ecosystem featuring innovative exploration tools, comprehensive resources, and an advanced utility interface.

This repository includes a responsive landing page for the OmniSwitch platform, a network intelligence and IT operations ecosystem described in the project brief.

## Run locally

From the project root, start a static file server:

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000 in a browser.

## Endpoint provisioning package

The cross-platform Python package is in `core/provisioning/`. Its administrator
role is allowed every registered provisioning capability by default. You can
replace those role rules when constructing `ProvisioningController`; unknown
capabilities are denied. The caller's role must come from a trusted
authentication layer—this package does not authenticate users.

Supported provisioning includes native package operations (winget, Homebrew,
and detected Linux package managers), managed dotfile synchronization with
backups, user-scoped maintenance scheduling, and allow-listed Linux network
buffer tuning. Package operations support dry runs. Dotfile and tuning
operations expose rollback information where restoration is available.

For example:

```python
from core.provisioning import ProvisioningController

controller = ProvisioningController()
result = controller.install_package("curl", role="admin", dry_run=True)
print(result.to_dict())
```

The other OmniSwitch feature areas described in the product brief are not
implemented by this provisioning package. They can be added as registered
capabilities and assigned role rules as their implementations are developed.

Run the package tests with:

```bash
python3 -m unittest discover -s tests
```

## Private management API foundation

The Python API adds user sessions, configurable roles, an enabled capability
registry, and an audit log. The six existing provisioning capabilities are
enabled at first database initialization; the `admin` role can use every
enabled capability. Administrators can add capabilities, enable or disable
them, create roles, and grant selected capabilities. Unknown capabilities
remain denied until registered. The API does not expose a route to run
arbitrary commands.

Install the project and its API dependencies, then initialize the private
database and interactively create the first administrator:

```bash
python3 -m pip install -e ".[test]"
omniswitch-bootstrap-admin
omniswitch-api
```

By default, the API binds to `127.0.0.1:8080`. Set `OMNISWITCH_DB_PATH` to
choose a different SQLite file. The interactive bootstrap refuses to create a
second initial account once any user exists. Login returns an expiring bearer
token; send it as `Authorization: Bearer <token>`. API documentation is
available at http://127.0.0.1:8080/docs.

The bootstrap administrator can create users and roles through the API. Role
identity is derived from the authenticated account, never from a caller
supplied role field. Store and back up the SQLite database securely; for
remote/private-network deployment, put the API behind HTTPS and an appropriate
network access boundary. The bundled server defaults to loopback and is for
local development.

Run API and provisioning tests with:

```bash
python3 -m unittest discover -s tests
```
