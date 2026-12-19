# Contributing to GhydraMCP

Thank you for your interest in contributing to GhydraMCP! This document provides guidelines and information for contributors.

## Table of Contents

- [Project Structure](#project-structure)
- [Development Setup](#development-setup)
- [Versioning](#versioning)
- [Code Standards](#code-standards)
- [Pull Request Process](#pull-request-process)
- [Release Process](#release-process)

## Project Structure

- `src/main/java/eu/starsong/ghidra/` contains the plugin, loader, backend, HTTP endpoints and workbench.
- `bridge_mcp_hydra.py` implements the MCP bridge.
- `ghydra/` contains the command-line client.
- [TESTING.md](TESTING.md) describes the test suites and their dependencies.

## Development Setup

### Prerequisites

- Java 21 (required for plugin development)
- Maven 3.8+
- Python 3.11+
- Ghidra (latest stable version recommended)

### Building from Source

```bash
# Clone the repository
git clone https://github.com/starsong-consulting/GhydraMCP.git
cd GhydraMCP

# Build release archives
./scripts/build_release.sh
```

This creates:
- `target/GhydraMCP-[label].zip` - The Ghidra plugin only
- `target/GhydraMCP-Complete-[label].zip` - Complete package with plugin and bridge script
- `target/GhydraMCP-backend-[label].jar` - Backend artifact for live updates
- `target/GhydraMCP-[label]-SHA256SUMS.txt` - SHA-256 checksums for archives and backend

For a release build with stable GitHub-ready filenames, pass the release tag explicitly:

```bash
./scripts/build_release.sh --label v2.2.0
```

### Installing for Development

1. Build the project as described above
2. In Ghidra, go to `File` -> `Install Extensions`
3. Click the `+` button
4. Select the `GhydraMCP-vX.Y.Z.zip` file
5. Restart Ghidra
6. Enable the plugin in `File` -> `Configure` -> `Developer`

After installing the loader once, use `./reload_plugin.sh target/GhydraMCP-backend.jar` or the MCP `plugin_update` tool for backend-only iterations. Run `mvn package` first to create a new artifact. Keep the backend outside the extension's `lib` directory; Ghidra must not load those classes permanently. The complete archive also contains a standalone backend JAR.

The public `reload.Backend`, `BackendContext`, and `ProgramState` types form the loader boundary. Backend implementation types must never be stored in permanent loader state. Register routes without starting sockets or tasks; expose outstanding background work through `Backend.isIdle()`, release per-instance resources in `close()`, and shut down generation-wide workers in `retireGeneration()`. Every published request runs through a generation lease; update controls are served by the permanent listener. The coordinator serializes updates and tool lifecycle operations off Swing.

Incompatible changes to this boundary require incrementing `BackendStore.PROTOCOL` and the matching `Ghydra-Loader-Protocol` Maven manifest entry, then reinstalling/restarting the loader. Changes to the HTTP API version likewise require matching `BackendStore.API_VERSION`, `ApiConstants.API_VERSION`, the backend manifest, and bridge compatibility. Backend JARs may contain implementation classes under `eu.starsong.ghidra` but cannot include loader classes or replace Ghidra classes. New Python MCP tool definitions require reconnecting the MCP client. See [TESTING.md](TESTING.md) for isolated reload checks and the live GUI test procedure.

### Python setup

Install the CLI and bridge into a virtual environment from the repository root.

```bash
python -m pip install -e .
```

## Versioning

GhydraMCP follows semantic versioning (SemVer) and uses explicit API versions:

GitHub releases are built from version tags in the form `vX.Y.Z`. The workflow uses that tag as the zip filename label so release assets are published as `GhydraMCP-vX.Y.Z.zip` and `GhydraMCP-Complete-vX.Y.Z.zip`.

The plugin and bridge report their implementation versions through
`PLUGIN_VERSION` in `ApiConstants.java` and `BRIDGE_VERSION` in
`bridge_mcp_hydra.py`. The bridge compares `REQUIRED_API_VERSION` with
the plugin's `API_VERSION` when connecting.

### When to Update Versions

- **Patch Version** (`x.y.Z`): Bug fixes and minor changes that don't affect API compatibility
- **Minor Version** (`x.Y.z`): New features that are backward compatible
- **Major Version** (`X.y.z`): Breaking changes that aren't backward compatible
- **API Version**: Only increment when making incompatible API changes

### Important Versioning Rules

1. **Bridge Modifications**: When modifying the MCP bridge script (`bridge_mcp_hydra.py`), update the `BRIDGE_VERSION` string but only update the `REQUIRED_API_VERSION` if the changes require API compatibility changes.

2. **Java Plugin Modifications**: When making changes to the Java plugin:
   - Update `PLUGIN_VERSION` string for all changes
   - Only increment `API_VERSION` when introducing breaking changes to the API

3. **API Compatibility**: The bridge script and Java plugin must have matching API versions to work together. The bridge verifies this at runtime.

## Code Standards

### Java Code Standards

- Follow Java naming conventions
- Add comprehensive JavaDoc comments for public methods
- Ensure proper exception handling
- Follow Ghidra extension development best practices
- Follow HATEOAS principles for API endpoints
- Implement proper null checks and input validation

### Python Code Standards

- Follow PEP 8 style guidelines
- Add docstrings for all functions
- Use type hints for function parameters and return types
- Implement proper error handling
- Ensure thread-safety for multi-threaded operations

### Commit Message Standards

Follow the conventional commits format:

```
<type>: <description>

[optional body]

[optional footer(s)]
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring without functionality changes
- `perf`: Performance improvements
- `test`: Adding or updating tests
- `build`: Build system changes
- `ci`: CI configuration changes
- `chore`: Other changes that don't modify src or test files

Example:
```
feat: Add support for string listing in binary files

This adds a new endpoint to list all defined strings in the binary
with pagination and filtering by content.

Closes #123
```

## Pull Request Process

1. **Branch Naming Convention**:
   - Features: `feature/short-description`
   - Fixes: `fix/issue-description`
   - Documentation: `docs/description`

2. **Before Creating a PR**:
   - Ensure all tests pass
   - Update documentation if needed
   - Update version numbers if needed
   - Add appropriate entries to CHANGELOG.md

3. **PR Template**:
   - Clearly describe the changes
   - Reference any related issues
   - Include any special testing instructions
   - List any breaking changes

4. **Review Process**:
   - At least one core contributor must review and approve
   - Address all requested changes
   - Ensure CI checks pass

## Release Process

1. **Preparation**:
   - Ensure all tests pass
   - Update version numbers in:
     - `src/main/java/eu/starsong/ghidra/api/ApiConstants.java`
     - `bridge_mcp_hydra.py`
   - Update CHANGELOG.md with release notes
   - Move content from "Unreleased" section to a new release section
   - Merge all changes to the main branch

2. **Creating a Release**:
   - Tag the release commit with the version number (e.g., `v2.0.0`)
   - Push the tag to GitHub
   - The GitHub Actions workflow will automatically:
     - Build the release artifacts
     - Create a GitHub release
     - Upload the artifacts

3. **Post-Release**:
   - Update version numbers to next development version
   - Create a new "Unreleased" section in CHANGELOG.md
   - Announce the release in appropriate channels

## Testing

Run `python -m unittest discover -s tests` for offline checks. For Java changes,
run the relevant [Ghidra integration tests](TESTING.md) before submitting a PR.

## Questions and Support

If you have questions or need help, please:
1. Open an issue on GitHub
2. Check existing documentation
3. Reach out to the maintainers directly

Thank you for contributing to GhydraMCP!
