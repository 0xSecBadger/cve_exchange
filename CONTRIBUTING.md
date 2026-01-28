# Contributing to CVE Exchange

Thank you for considering contributing to CVE Exchange! This document provides guidelines and instructions for contributing.

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Getting Started](#getting-started)
3. [Development Setup](#development-setup)
4. [Code Style](#code-style)
5. [Pull Request Process](#pull-request-process)
6. [Reporting Issues](#reporting-issues)
7. [Architecture Overview](#architecture-overview)

## Code of Conduct

- Be respectful and inclusive
- Focus on constructive feedback
- Help others learn and grow

## Getting Started

### Prerequisites

- Python 3.12+
- Git
- uv (recommended) or pip

### Fork and Clone

```bash
# Fork the repository on GitHub, then:
git clone https://github.com/0xSecBadger/cve_exchange.git
cd cve_exchange
```

## Development Setup

### 1. Create Virtual Environment

```bash
# Using uv (recommended)
uv venv
source .venv/bin/activate

# Or using pip
python -m venv .venv
source .venv/bin/activate
```

### 2. Install Dependencies

```bash
# Install with dev dependencies
uv pip install -e ".[dev]"

# Or with pip
pip install -e ".[dev]"
```

### 3. Initialize Database

```bash
cvex init
cvex sync --sources nvd,cisa_kev,epss
```

### 4. Verify Setup

```bash
# Run linting
ruff check src/

# Run type checking
mypy src/
```

## Code Style

### Python Style Guide

We follow PEP 8 with these additional guidelines:

- **Line length**: 100 characters max
- **Imports**: Use `from __future__ import annotations` for type hints
- **Docstrings**: Google style docstrings for public APIs
- **Type hints**: Required for all public functions

### Formatting

```bash
# Format code
ruff format src/

# Check linting
ruff check src/

# Fix auto-fixable issues
ruff check --fix src/
```

### Example Code Style

```python
"""Module docstring describing purpose."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

from .exceptions import CVEExchangeError


def process_cve(cve_id: str, *, validate: bool = True) -> dict[str, Any]:
    """Process a CVE and return enriched data.

    Args:
        cve_id: The CVE identifier (e.g., "CVE-2024-1234")
        validate: Whether to validate the CVE format

    Returns:
        Dictionary containing enriched CVE data

    Raises:
        CVEExchangeError: If CVE processing fails
    """
    if validate and not cve_id.startswith("CVE-"):
        raise CVEExchangeError(f"Invalid CVE ID: {cve_id}")

    # Implementation...
    return {"cve_id": cve_id}
```

### Exception Handling

Use specific exceptions from `cve_exchange.exceptions`:

```python
from cve_exchange.exceptions import (
    CVEExchangeError,
    FetchError,
    ParseError,
    RateLimitError,
)

# Good - specific exception
try:
    data = await fetch_source(url)
except RateLimitError:
    await asyncio.sleep(60)
except FetchError as e:
    logger.error(f"Network error: {e}")

# Avoid - bare Exception (unless for graceful degradation in UI)
try:
    widget.update()
except Exception as e:  # Only OK in TUI for robustness
    logger.debug(f"Widget update failed: {e}")
```

## Pull Request Process

### 1. Create a Branch

```bash
git checkout -b feature/your-feature-name
# or
git checkout -b fix/issue-description
```

### 2. Make Changes

- Write code following the style guide
- Update documentation if needed

### 3. Commit

```bash
# Use conventional commits
git commit -m "feat: add new vulnerability filter"
git commit -m "fix: resolve scoring calculation bug"
git commit -m "docs: update API reference"
git commit -m "refactor: extract common JSON utilities"
```

### 4. Run Quality Checks

```bash
# All checks must pass
ruff check src/
ruff format --check src/
mypy src/
```

### 5. Push and Create PR

```bash
git push origin feature/your-feature-name
```

Then create a Pull Request on GitHub with:
- Clear title describing the change
- Description of what and why
- Link to related issues
- Screenshots for UI changes

### PR Checklist

- [ ] Code follows style guide
- [ ] Documentation updated (if applicable)
- [ ] No new linting warnings
- [ ] Commit messages follow conventional format

## Reporting Issues

### Bug Reports

Include:
1. **Description**: Clear description of the bug
2. **Steps to Reproduce**: Minimal steps to reproduce
3. **Expected Behavior**: What should happen
4. **Actual Behavior**: What actually happens
5. **Environment**: Python version, OS, CVE Exchange version
6. **Logs**: Relevant error messages or logs

### Feature Requests

Include:
1. **Problem**: What problem does this solve?
2. **Proposed Solution**: How should it work?
3. **Alternatives**: Other approaches considered
4. **Use Case**: Who benefits and how?

## Architecture Overview

### Project Structure

```
src/cve_exchange/
├── cli/                 # CLI commands (modular)
│   ├── __init__.py      # Main app entry point
│   ├── core.py          # Core commands (init, sync, etc.)
│   ├── listings.py      # Listing commands (top, fresh, show)
│   ├── collections.py   # Watchlist/portfolio commands
│   └── utils.py         # Shared utilities
├── tui/                 # Terminal UI (Textual)
│   ├── app.py           # Main TUI application
│   ├── mixins/          # Functionality mixins
│   ├── widgets/         # Custom widgets
│   └── services.py      # TUI services
├── sources/             # Data sources
├── exceptions.py        # Exception hierarchy
├── db.py                # Database operations
├── schemas.py           # Pydantic schemas
├── models.py            # SQLAlchemy models
├── sync.py              # Full sync logic
├── quick_update.py      # Quick update logic
└── score.py             # Scoring algorithm
```

### Key Concepts

| Concept | Description |
|---------|-------------|
| **Hot Score** | Prioritization score (0-100) based on exploitability |
| **Intel** | Enriched CVE data from multiple sources |
| **Watchlist** | User's tracked CVEs |
| **Portfolio** | Categorized CVE tracking (tracking/investigating/remediated) |

### Adding a New Source

1. Create `sources/your_source.py`:

```python
from .base import BaseSource, SourceResult

class YourSource(BaseSource):
    name = "your_source"

    async def fetch(self) -> SourceResult:
        # Implementation
        pass
```

2. Register in `sources/__init__.py`

## Questions?

- Check existing issues and discussions
- Open a new issue for questions
- Review the documentation in `docs/`

Thank you for contributing!
