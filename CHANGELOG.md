# Changelog

## [2.0.3](https://github.com/DevHatRo/outbound-smtp/compare/v2.0.2...v2.0.3) (2026-12-31)


### Bug Fixes

* **deps:** require ssl_client &gt;= 1.38.0-r13 in the runtime image ([75f36d5](https://github.com/DevHatRo/outbound-smtp/commit/75f36d57c54ae44a303b76432f56a22ed77e64ba))
* **deps:** upgrade busybox packages in the runtime image ([9292f75](https://github.com/DevHatRo/outbound-smtp/commit/9292f75df070c790adb1c726ccc6bc8ffa3e761e))

## [2.0.2](https://github.com/DevHatRo/outbound-smtp/compare/v2.0.1...v2.0.2) (2026-12-23)


### Bug Fixes

* **deps:** bump alpine from 3.24 to 3.25 in the docker-minor-patch group ([#15](https://github.com/DevHatRo/outbound-smtp/issues/15)) ([3117899](https://github.com/DevHatRo/outbound-smtp/commit/3117899249a21a485e752c905b510484889a9319))
* **deps:** bump the go-minor-patch group across 1 directory with 9 updates ([#14](https://github.com/DevHatRo/outbound-smtp/issues/14)) ([85fcf05](https://github.com/DevHatRo/outbound-smtp/commit/85fcf05b3cab516d908052d7de83c12c6bb2ebd9))
* **deps:** Go 1.27.5 and dependency updates ([#17](https://github.com/DevHatRo/outbound-smtp/issues/17)) ([51ec6ed](https://github.com/DevHatRo/outbound-smtp/commit/51ec6ede08bbec0775c987d74a2876212b2e150d))

## [2.0.1](https://github.com/DevHatRo/outbound-smtp/compare/v2.0.0...v2.0.1) (2026-12-02)


### Bug Fixes

* **deps:** bump github.com/go-acme/lego/v5 ([#10](https://github.com/DevHatRo/outbound-smtp/issues/10)) ([4256ff3](https://github.com/DevHatRo/outbound-smtp/commit/4256ff37ffdf236beaf6f301861f6817a875aeae))

## [2.0.0](https://github.com/DevHatRo/outbound-smtp/compare/v1.1.0...v2.0.0) (2026-11-25)


### ⚠ BREAKING CHANGES

* **relay:** rate limits (RATE_LIMIT_*_PER_HOUR and --rate) count recipients, not messages. Smarthosts require a certificate valid for SMARTHOST_HOST and never fall back to plaintext, with or without credentials.

### Bug Fixes

* **relay:** close audit findings in queue, limits, smarthost TLS and DKIM ([#7](https://github.com/DevHatRo/outbound-smtp/issues/7)) ([03f3d14](https://github.com/DevHatRo/outbound-smtp/commit/03f3d14416ab19b84206453d5d2127c112752d5e))

## [1.1.0](https://github.com/DevHatRo/outbound-smtp/compare/v1.0.1...v1.1.0) (2026-11-25)


### Features

* add LOG_RECIPIENTS to log full recipient addresses ([#5](https://github.com/DevHatRo/outbound-smtp/issues/5)) ([12b09de](https://github.com/DevHatRo/outbound-smtp/commit/12b09dedc4faa28d056893d377b3d6ab41b1963c))

## [1.0.1](https://github.com/DevHatRo/outbound-smtp/compare/v1.0.0...v1.0.1) (2026-11-25)


### Bug Fixes

* address review findings from the initial implementation ([#3](https://github.com/DevHatRo/outbound-smtp/issues/3)) ([1aa538a](https://github.com/DevHatRo/outbound-smtp/commit/1aa538a07ceb9e6c6490b76153b37bf1a89c6206))

## 1.0.0 (2026-11-25)


### Features

* outbound-only SMTP relay with DKIM signing ([08c278f](https://github.com/DevHatRo/outbound-smtp/commit/08c278f4c97c16c96a6237f52b827671e477b3d3))
