# Changelog

## v0.2.0 - 2026-12-19

### Bug fixes

- **Breaking** Canonicalise query strings and header values to the SigV4 spec [#20](https://github.com/NRWLDev/auth-aws4/issues/20) [[98bfbc2](https://github.com/NRWLDev/auth-aws4/commit/98bfbc2cee524601f94c178c825ed8891497e44e)]
- Sign httpx request bodies as bytes, raise AWS4Exception for malformed headers and drop python-dateutil [#19](https://github.com/NRWLDev/auth-aws4/issues/19) [[024f384](https://github.com/NRWLDev/auth-aws4/commit/024f384db50f06807989d48dfeb28a1689a904f4)]
- Compare signatures in constant time, stop logging key material and fix access key id generation [#18](https://github.com/NRWLDev/auth-aws4/issues/18) [[e8a43a7](https://github.com/NRWLDev/auth-aws4/commit/e8a43a7988668936856c43965eccd63804bdc3ce)]

### Features and Improvements

- Optional payload signing over https and a configurable drift window [#21](https://github.com/NRWLDev/auth-aws4/issues/21) [[2307b95](https://github.com/NRWLDev/auth-aws4/commit/2307b955b9e31221cb60d2643101af1e382d9b79)]
- **Breaking** Make sign_request parameters keyword-only [[df2df1e](https://github.com/NRWLDev/auth-aws4/commit/df2df1ed0ccb96edb1818f77b158089215626b56)]
- **Breaking** Drop support for Python 3.10 [[ac72f90](https://github.com/NRWLDev/auth-aws4/commit/ac72f9028bfe7b4ffc3912e50b4e23d0f6f4789b)]

### Miscellaneous

- Exclude CHANGELOG.md from typos [[026f158](https://github.com/NRWLDev/auth-aws4/commit/026f1588868523c8b6dfabcee3a26f87564e83ae)]
- Refresh uv.lock dependencies and add Dependabot [[f3e60ec](https://github.com/NRWLDev/auth-aws4/commit/f3e60ec6740fe03638eed7eddb7079b57d9c3118)]
- Bump the package version in uv.lock on release [[ef3b27e](https://github.com/NRWLDev/auth-aws4/commit/ef3b27ee324102b53e8706bce0335df6717a0384)]
- Drop redundant ruff ignores [[8f33355](https://github.com/NRWLDev/auth-aws4/commit/8f33355d40a28a200c2e48ef201619d929557692)]
- Align ruff versions and drop preview formatting [[01c4ac8](https://github.com/NRWLDev/auth-aws4/commit/01c4ac81f091dbf4c7e544adbeb3cddfe9a71524)]
- Migrate changelog generation from changelog-gen to git-cliff [[52efa25](https://github.com/NRWLDev/auth-aws4/commit/52efa2570286120ad6fdf4fe6524a62e701c4475)]
- Move dev dependencies to a dependency group [[e515248](https://github.com/NRWLDev/auth-aws4/commit/e5152482e8b672366628be68361206f368a36435)]
- Migrate from pre-commit to prek [[e66bf5f](https://github.com/NRWLDev/auth-aws4/commit/e66bf5f9056207d20e47607d3bd3dae021d4ded4)]
- Upgrade ty to 1.x and use the astral ty pre-commit hook [[76b5ba4](https://github.com/NRWLDev/auth-aws4/commit/76b5ba4eac6b9feb1817c36162e65a828c0d5500)]
- Drop macOS from most test matrices and cancel superseded runs [[85ca087](https://github.com/NRWLDev/auth-aws4/commit/85ca087b0678c946cd9da8250a1aedb21d59b774)]
- Set up Python 3.10 instead of 3.9 in workflows [[b9f1864](https://github.com/NRWLDev/auth-aws4/commit/b9f1864034a6b46972505a85a01981aebe20e93b)]
- Remove manual ty check in pipeline [[02057b8](https://github.com/NRWLDev/auth-aws4/commit/02057b8a063cd5940362c0771370adee02838dbb)]
- Add ty pre-commit check. [[5973b03](https://github.com/NRWLDev/auth-aws4/commit/5973b035753a3109548a936c239b5ab02788569c)]
- Run test pipeline on py3.14 [[047c586](https://github.com/NRWLDev/auth-aws4/commit/047c58647507c449c808bca0e1ed2dc3174ecec7)]
- Update typos crate [[f9b32e2](https://github.com/NRWLDev/auth-aws4/commit/f9b32e2b967e135af8048192693f13c547775517)]
- Run ty in style pipeline [[4cbc67d](https://github.com/NRWLDev/auth-aws4/commit/4cbc67dccb1b6b67da1c53c12256ee58b245eb15)]

### Refactor

- **Breaking** Merge duplicate canonical request functions and make configuration dataclasses frozen [#22](https://github.com/NRWLDev/auth-aws4/issues/22) [[be0d6db](https://github.com/NRWLDev/auth-aws4/commit/be0d6db0b01f9be7b69dfc69c5cd2d088b68d1cd)]

## v0.1.13 - 2026-03-06

### Miscellaneous

- Update to py3.13 support, drop EOL python versions. [[ccdd5c0](https://github.com/NRWLDev/auth-aws4/commit/ccdd5c03b203e42b097fb99273d3c9db65c61dbf)]

## v0.1.12 - 2025-05-14

### Bug fixes

- Handle missing Authorization header cleanly. [[cd63442](https://github.com/NRWLDev/auth-aws4/commit/cd63442e5d58f44f7e29a2bd26e42624af5d15d2)]

## v0.1.11 - 2025-05-14

### Bug fixes

- Validate authorization header format when parsing and raise on issues. [[436b3ac](https://github.com/NRWLDev/auth-aws4/commit/436b3acd680a5330dd3d52c04b12daa69e70b1fc)]

## v0.1.10 - 2025-05-05

### Documentation

- Add documentation url for pypi. [[7fd4eb8](https://github.com/NRWLDev/auth-aws4/commit/7fd4eb8d9db7d7829d0c994f2826e92384f8e6d8)]

## v0.1.9 - 2025-05-05

### Bug fixes

- Ensure urls render in pypi. [[c0d62bf](https://github.com/NRWLDev/auth-aws4/commit/c0d62bf5ba5b04bde1eb7c5fcb8c75cd7845be34)]

## v0.1.8 - 2024-09-09

### Miscellaneous

- Migrate from poetry to uv for dependency and build management [[5246097](https://github.com/NRWLDev/auth-aws4/commit/5246097c593b376276870cfccf86aa029928e53b)]
- Update changelog-gen and related configuration. [[f8f51b9](https://github.com/NRWLDev/auth-aws4/commit/f8f51b9fa80530a2951cdad74b2f1b7d93057b10)]

## v0.1.7 - 2024-08-30

### Features and Improvements

- Implement httpx client using httpx.Auth instead of a callable. [[c5be7fc](https://github.com/NRWLDev/auth-aws4/commit/c5be7fcf32c33eea40c60e6992421df37149be85)]

## v0.1.6 - 2024-08-03

### Features and Improvements

- Add httpx auth implementation with httpx.Request protocol for type hinting. [[54aba90](https://github.com/NRWLDev/auth-aws4/commit/54aba90fd2f88a36f93516891b2956f08866bddf)]

### Miscellaneous

- Fix type hints for URL protocol. [[3e1e5ec](https://github.com/NRWLDev/auth-aws4/commit/3e1e5ec8716878c2aab35602b951c8ff600ba8ec)]

## v0.1.5 - 2024-08-03

### Features and Improvements

- Add keypair generation utils [#1](https://github.com/NRWLDev/auth-aws4/issues/1) [[5da7743](https://github.com/NRWLDev/auth-aws4/commit/5da774396a9017e7560e7f177abaea5cd3164399)]

## v0.1.4 - 2024-08-01

### Bug fixes

- Fix datetime type hints. [[45ef312](https://github.com/NRWLDev/auth-aws4/commit/45ef312ec512b3535d194571aeb607f44d9ce726)]
- Improve typing to support passing URL objects directly. [[e14ad65](https://github.com/NRWLDev/auth-aws4/commit/e14ad659494bba1799ee77465c692ccecfd98e5c)]

### Miscellaneous

- Add initial documentation. [[1b31d4a](https://github.com/NRWLDev/auth-aws4/commit/1b31d4a3d33ae60571e355c18a30590fb1470d21)]
- Add tests for URL and str based urls. [[1aeeaa5](https://github.com/NRWLDev/auth-aws4/commit/1aeeaa5d5c25a6ba130675cb62bad5e25f152b5e)]

## v0.1.3 - 2024-07-30

### Bug fixes

- Add dateutil as a dependency [[6b7bb14](https://github.com/NRWLDev/auth-aws4/commit/6b7bb147b759bb4225948a6cb5f2d29800e21efa)]

### Miscellaneous

- Add tests for custom algorithm support [[d6888e5](https://github.com/NRWLDev/auth-aws4/commit/d6888e5aeaeb8ec1643cb0f87292ca4c58361384)]

## v0.1.2 - 2024-07-24

### Features and Improvements

- Add support for custom header algorithms [[00e905a](https://github.com/NRWLDev/auth-aws4/commit/00e905ac771ecfbd8d790575009b62a86b5bc424)]

## v0.1.1 - 2024-07-24

### Miscellaneous

- Add py.typed file [[9f2c82f](https://github.com/NRWLDev/auth-aws4/commit/9f2c82f86e654d7a83c2b642a81d0e4a6f8ab902)]

## v0.1.0 - 2024-07-24

### Features and Improvements

- Initial implementation of AWS4 request signing. [[d8efa43](https://github.com/NRWLDev/auth-aws4/commit/d8efa433ebff5764277a21abd6cdf09e16882c81)]
