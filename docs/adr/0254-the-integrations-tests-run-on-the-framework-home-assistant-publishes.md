---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, accepted with the merge); proposed by Claude
---

# The integration's tests run on the framework Home Assistant publishes

Applies [ADR-0214](0214-the-workflow-actions-and-the-test-packages-are-raised-to-their-newest-release.md) (test
packages at their newest release) where a package has no newer release because another one took its place.

## Context and Problem Statement

The tests of the integration ran on `pytest-homeassistant-custom-component`, a copy of Home Assistant's own test
helpers that a third party extracted for each release. It is discontinued: its last release, 0.13.375, brings Home
Assistant 2026.10.4, and its README points to `pytest-homeassistant`, which Home Assistant publishes from its own
repository with each of its releases.

ADR-0214 pins the framework at its newest release and lets it decide which Home Assistant the tests run against. With a
discontinued package that rule holds the tests at 2026.10.4 for good, while installations move on.

The old package also left the version of `habluetooth` open, although it patches a function of it in every test. Home
Assistant pins `habluetooth` in a constraints file pip does not read, so a fresh environment took the newest one, and
with version 10, which no longer has that function, every test failed at setup. A bound of our own
(`habluetooth<10`) kept them running.

Which framework do the tests run on, and what holds its indirect packages at versions it works with?

## Decision Drivers

* The tests run against the Home Assistant that installations have or get next.
* A fresh installation of `ha/requirements_test.txt` gives a working environment, today and later.
* No bounds of our own on packages the integration does not use.
* Faults the tests leave behind stay errors (`filterwarnings` in `pytest.ini`).

## Considered Options

1. Stay on `pytest-homeassistant-custom-component` with the bound on `habluetooth`.
2. Move to `pytest-homeassistant` and keep the bound.
3. Move to `pytest-homeassistant` with its extra `bluetooth`.

## Decision Outcome

Chosen option: **3**.

* **One version.** `pytest-homeassistant` has the version of the Home Assistant it brings. Raising it (ADR-0214) is
  raising the Home Assistant of the tests; pre-releases are left out. The test pin of `asyncssh` follows in the same
  change, to the version that Home Assistant pins for its `sftp_storage` integration.
* **The extra `bluetooth`.** The integration has nothing to do with Bluetooth, but the new framework patches
  `habluetooth` for every test as well, and its base installation leaves the version open too. The extra pins
  `habluetooth` and its companions at the versions Home Assistant pins. The bound of our own goes.
* **`addopts = -p no:respx`** in `pytest.ini`, as the framework's README asks: Home Assistant installs its own `httpx`
  before `respx` is imported. The framework's HTTP mocks do not need the plugin.
* **No fixture of our own that enables custom integrations.** The framework's `hass` does so by itself. Tests that do
  not ask for `hass` no longer start one.
* The strict warning filters stay as they are.

The oldest Home Assistant the integration supports (`hacs.json`) does not change with the framework.

### Consequences

* Good, because the tests follow Home Assistant's releases again, and its deprecations show before they break an
  installation.
* Good, because the helpers come from the project they test against, in step with each release.
* Good, because the Bluetooth packages the framework patches have the versions an installation has.
* Bad, because the tests run against one Home Assistant only: what the integration needs in the oldest supported one is
  no longer covered once the two differ.
* Bad, because an indirect package outside the extra still is as new as pip finds it: one that breaks the framework
  breaks a fresh environment again.
* Bad, because a raise can bring changes of Home Assistant's core that the tests have to follow, as a played
  integration whose `async_setup_entry` returns a boolean: Home Assistant refuses that for the name of one of its own
  integrations and allows it for custom ones.

### Confirmation

`ha/requirements_test.txt` names the framework with its extra and no bound on `habluetooth`. In an environment
installed from the file alone, `ruff` and all tests of the integration pass, the end-to-end tests with the real hub and
agent included; the GitHub checks install it anew with every run.

## Pros and Cons of the Options

### Stay on `pytest-homeassistant-custom-component` with the bound on `habluetooth`

* Good, because nothing changes.
* Bad, because the tests stay at Home Assistant 2026.10.4.
* Bad, because a discontinued framework never catches up with its indirect packages: each one that breaks it needs
  another bound of our own.

### Move to `pytest-homeassistant` and keep the bound

* Good, because fewer packages are installed.
* Bad, because the bound has to be found again whenever `habluetooth` or the framework changes, while the framework
  already states the matching version in its extra.
