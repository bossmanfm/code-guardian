# Code Guardian

Multi-check code quality scanner untuk security, secrets, TODOs, dan best practices.

## Features

- Secret detection (API keys, tokens, passwords)
- Debug statement checks (console.log, debugger)
- TODO/FIXME tracking
- Security pattern detection
- Custom rule support

## Setup

```bash
npm install
npm start
```

## Commands

| Command | Description |
|---------|-------------|
| `scan [files]` | Scan files for issues |
| `watch` | Watch mode - scan on file change |
| `report` | Generate HTML report |
| `rules` | List enabled rules |

## License

MIT
