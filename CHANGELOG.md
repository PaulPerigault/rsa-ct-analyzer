# Changelog

## 0.1.0 (2026-12-24)


### Features

* **ct:** resume a crawl and slow down on 429 ([#47](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/47)) ([d9f3e75](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/d9f3e75fd07cecfd5b2c8f671414ab1dcd403b7f))
* **report:** version the json report and publish its schema ([#50](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/50)) ([c918dd5](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/c918dd51725c0ce5603287c28d8a9e1db27cb97c))
* **wasm:** add the rsa-core rust crate with the base checks ([#51](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/51)) ([56fe0b7](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/56fe0b766c762d4999dc60f9cec0de05fe7c7e78))
* **wasm:** browser module with a size budget ([#58](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/58)) ([e2eaa2f](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/e2eaa2f29b424e1da9303be305e34b978a9e95d2))
* **wasm:** build the shared-prime finding in rsa-core ([#57](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/57)) ([4c5f51d](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/4c5f51d90bc68e69c613d9b7ba62359e8ef7e5d5))
* **web:** check a key in the browser with webassembly ([#61](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/61)) ([5fa420f](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/5fa420f21305a807749b8edf1d5bc3a1c115c048))
* **web:** static site on the design system tokens ([#59](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/59)) ([9a3333a](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/9a3333afd5b73e7c88f32c68ad872be0b4609e29))


### Bug Fixes

* **ci:** keep majors and providers out of the dependabot auto-merge ([#43](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/43)) ([8e9e0c0](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/8e9e0c0b259d80067b8a107db5561bd3d3647764))
* **ci:** leave 0.x minor updates for review ([#56](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/56)) ([a017077](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/a017077c42dc7a3e83757a8cf81fbfcdad6d1875))
* quote the issue form texts that yaml cut at the hash sign ([#25](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/25)) ([ac274a7](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/ac274a7d5ede6bd962893b99befbd1c87aaa0786))


### Performance Improvements

* **batchgcd:** benchmark the batch gcd and correct the scaling claim ([#49](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/49)) ([d3ca335](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/d3ca3357130aa3d13d74c9b80ff233c13fd84b16))


### Continuous Integration

* open the release pr as a draft and add adr 0006 ([#17](https://github.com/PaulPerigault/rsa-ct-analyzer/issues/17)) ([2cd5999](https://github.com/PaulPerigault/rsa-ct-analyzer/commit/2cd59998b8f25263537c8e8f819f8991705022d4))
