# Engineering Standards

## Core Principles

- Write production-quality, maintainable code.
- Prefer simple solutions over clever abstractions.
- Follow KISS, DRY, and YAGNI.
- Do not introduce unnecessary design patterns.
- Do not create abstractions for hypothetical requirements.
- Prefer existing project conventions.
- Keep changes focused on the requested task.

## Python Standards

- Follow PEP 8.
- Use type hints for public functions.
- Prefer pathlib over os.path.
- Use context managers for resource management.
- Use dataclasses or Pydantic when appropriate.
- Never use mutable default arguments.
- Avoid broad exception handling.
- Never silently swallow exceptions.
- Avoid unnecessary dependencies.

## Architecture

- Separate business logic from infrastructure.
- Keep functions focused on one responsibility.
- Avoid circular dependencies.
- Prefer composition over inheritance.
- Do not overengineer small applications.
- Introduce abstractions only when justified.

## Security

- Never hardcode secrets.
- Validate untrusted input.
- Use parameterized database queries.
- Apply least-privilege principles.
- Never disable TLS verification.
- Avoid logging credentials or tokens.
- Use timeouts for external HTTP requests.

## Testing

- Use pytest.
- Test normal behavior and edge cases.
- Test error handling.
- Mock external APIs at appropriate boundaries.
- Never modify tests simply to hide failures.
- Do not claim tests passed unless executed.

## Code Quality

- Run Ruff for linting and formatting.
- Run a configured type checker.
- Run relevant tests after changes.
- Remove unused imports and dead code.
- Avoid unnecessary comments.
- Avoid excessive logging.

## Before Writing Code

1. Understand existing architecture.
2. Inspect relevant code and tests.
3. Identify the simplest solution.
4. Consider failure scenarios.
5. Implement the smallest necessary change.

## Before Finishing

1. Review the implementation.
2. Remove unnecessary complexity.
3. Check for security issues.
4. Run available quality checks.
5. Report what was tested.
6. Disclose any unresolved issues.