# Changelog

## [0.1.7](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.6...authstep-v0.1.7) (2026-12-30)


### Miscellaneous

* **renovate:** batch non-major updates into one weekly pull request ([96bc492](https://github.com/JeffResc/AuthStep/commit/96bc492ff2c2dae2b2cb173017d5125c5946079d))
* **renovate:** batch non-major updates into one weekly pull request ([789e9d8](https://github.com/JeffResc/AuthStep/commit/789e9d8adeb0f204764825edd901293722350337))

## [0.1.6](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.5...authstep-v0.1.6) (2026-12-29)


### Features

* **auth:** reject a login when its email already belongs to another subject ([63d14fe](https://github.com/JeffResc/AuthStep/commit/63d14feb9d0ba94a1073bc27b8921b3f7b4aac17))
* **auth:** reject a login when its email already belongs to another subject ([f7bded2](https://github.com/JeffResc/AuthStep/commit/f7bded2e93c8d51e3d1c3f44d5164c1830bb2ddd))
* **web:** add a favicon, a skip link and the color-scheme meta tag ([c939b4e](https://github.com/JeffResc/AuthStep/commit/c939b4ed18b7458433f22f65d76479f2f24fa3cc))
* **web:** add a favicon, a skip link and the color-scheme meta tag ([d7320e9](https://github.com/JeffResc/AuthStep/commit/d7320e96bf3231ff972b9007f277b733435d0afd))
* **web:** keep portals out of search results with X-Robots-Tag ([c765a0b](https://github.com/JeffResc/AuthStep/commit/c765a0b24cf57bd99c4ba1f9cd31d725149dad03))
* **web:** keep portals out of search results with X-Robots-Tag ([a8d7bf0](https://github.com/JeffResc/AuthStep/commit/a8d7bf02586934e39d6444f89cfef7b7777f761a))
* **web:** require Trusted Types in the content security policy ([42c4291](https://github.com/JeffResc/AuthStep/commit/42c4291a9b24bae55cd877e7db750ee01a7909c8))
* **web:** require Trusted Types in the content security policy ([025b7c8](https://github.com/JeffResc/AuthStep/commit/025b7c8668d866121489c0acd3b359cc15240b55))
* **web:** send Cross-Origin-Opener-Policy and Permissions-Policy headers ([3f33aa1](https://github.com/JeffResc/AuthStep/commit/3f33aa1482dd774b2d03ab6d7e98f3f9d6ce0daa))
* **web:** send Cross-Origin-Opener-Policy and Permissions-Policy headers ([29e15b6](https://github.com/JeffResc/AuthStep/commit/29e15b609e822ae5975309637ac9322c9806b823))
* **web:** serve static files with an ETag so browsers can revalidate them ([95febaf](https://github.com/JeffResc/AuthStep/commit/95febaffc43c17db01579675b10f7d7ee4b3d06a))
* **web:** serve static files with an ETag so browsers can revalidate them ([f9567f7](https://github.com/JeffResc/AuthStep/commit/f9567f7706285aaaddd2fbcef05ffc1aa582e220))


### Bug Fixes

* **admin:** report requests with an unknown outcome when revoking all certificates ([992628c](https://github.com/JeffResc/AuthStep/commit/992628ca25989717cb1f1740f19148b7e1297395))
* **admin:** report requests with an unknown outcome when revoking all certificates ([774663d](https://github.com/JeffResc/AuthStep/commit/774663d16ce975ee5ff20c22845a030f51ae18c4))
* answer with an error instead of dropping the connection when step-ca times out ([3183b45](https://github.com/JeffResc/AuthStep/commit/3183b457ae9474cc2796945945c83dc6d64e8763))
* answer with an error instead of dropping the connection when step-ca times out ([36e1e61](https://github.com/JeffResc/AuthStep/commit/36e1e61bf2b49d948583b0a3e0dc654cf9831ee3))
* **auth:** end a user's sessions on revoke-all and denied login ([6b21e6b](https://github.com/JeffResc/AuthStep/commit/6b21e6bc6d41e1d28e6001eb0fb843146d6623fb))
* **auth:** end a user's sessions when their certificates are revoked or their login is denied ([e9cbcc2](https://github.com/JeffResc/AuthStep/commit/e9cbcc26f00414591cdef1c245662a690d0a2ca3))
* **auth:** show an error when the identity provider hangs during sign-in ([100ac75](https://github.com/JeffResc/AuthStep/commit/100ac756063d913f6a4ad018a9b4d0491299fea0))
* **auth:** show an error when the identity provider hangs during sign-in ([078d942](https://github.com/JeffResc/AuthStep/commit/078d942c8629601ff1cfb4185ab30df1417ef12a))
* **auth:** start without the identity provider and keep trying to reach it ([f747a6e](https://github.com/JeffResc/AuthStep/commit/f747a6ee27366f16100ac199c1b0fad14e874026))
* **auth:** start without the identity provider and keep trying to reach it ([168d340](https://github.com/JeffResc/AuthStep/commit/168d3403ade7443e0b4ce7d63adeb1f5868ca948))
* **auth:** time out identity provider discovery and key requests that hang ([a5f56ce](https://github.com/JeffResc/AuthStep/commit/a5f56cee88482a458d1b3961208c49be11de9e1e))
* **certs:** block certificate issuance for a user offboarded while issuance is in flight ([307a95a](https://github.com/JeffResc/AuthStep/commit/307a95a5802b5c852736a4290f24cf800a7a8ca2))
* **certs:** block certificate issuance for a user offboarded while issuance is in flight ([a7dc3fa](https://github.com/JeffResc/AuthStep/commit/a7dc3fa63db0b9c0af602e9dd663fc08b8dfb0a2))
* **certs:** flag and audit certificate requests when step-ca's answer is lost ([0a6f3bf](https://github.com/JeffResc/AuthStep/commit/0a6f3bf171123ba4e01f425b0ee766df0b9321b4))
* **certs:** flag and audit certificate requests when step-ca's answer is lost ([2d3f681](https://github.com/JeffResc/AuthStep/commit/2d3f68119f273a51f5122ebda1ed98c52b6ec0b5))
* **certs:** refuse issuance when another account holds an active certificate for the email ([ebbf395](https://github.com/JeffResc/AuthStep/commit/ebbf395f1ce87d7aff880d7323dd79eace28ed12))
* **certs:** refuse issuance when another account holds an active certificate for the email ([c96ef10](https://github.com/JeffResc/AuthStep/commit/c96ef10a7b56ce8be2d61dd8fcc65fba7da9353a))
* **certs:** revoke a certificate that could not be recorded ([d0f649f](https://github.com/JeffResc/AuthStep/commit/d0f649fe1c5acd412ea2b0692dfe405afb151543))
* **certs:** revoke a certificate that could not be recorded ([faadee9](https://github.com/JeffResc/AuthStep/commit/faadee9746d2dbe5d9f20b67f63995fe7234121a))
* **certs:** show certificates whose outcome is unknown after a crash and let admins close them ([a6e8186](https://github.com/JeffResc/AuthStep/commit/a6e8186c12f7f2c05b4e3711f9720dda24c6a054))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.22.0 ([#55](https://github.com/JeffResc/AuthStep/issues/55)) ([3b9b7b0](https://github.com/JeffResc/AuthStep/commit/3b9b7b037cc431b9b81c7fabe7b6af6cb7327b29))
* **deps:** update module github.com/smallstep/pkcs7 to v0.3.0 ([07b8c03](https://github.com/JeffResc/AuthStep/commit/07b8c03009145ddd4f8801de831e815f52acc217))
* **deps:** update module github.com/smallstep/pkcs7 to v0.3.0 ([779bf0b](https://github.com/JeffResc/AuthStep/commit/779bf0bac1f0612904b5dca6f8fa93a75b672a0b))
* **deps:** update module go.step.sm/crypto to v0.96.1 ([b9039f5](https://github.com/JeffResc/AuthStep/commit/b9039f5bdf55d62814b4c990bfbd37a5fac579cb))
* **deps:** update module go.step.sm/crypto to v0.96.1 ([c9b4a6b](https://github.com/JeffResc/AuthStep/commit/c9b4a6b007717329295bffe9e4b5c3396a68de92))
* disable certificate renewal in the step-ca setup so that revocation cannot miss a renewed certificate ([5ceb4a5](https://github.com/JeffResc/AuthStep/commit/5ceb4a598505dc63d1a80c995d0f8201464ef300))
* disable certificate renewal in the step-ca setup so that revocation cannot miss a renewed certificate ([cde4128](https://github.com/JeffResc/AuthStep/commit/cde41281e57f7c09abf4feed7d9f1dd5867f7ab7))
* let certificates being issued finish on shutdown ([c5ea1d2](https://github.com/JeffResc/AuthStep/commit/c5ea1d26a837062f02352186f627288bbe6c5ea6))
* let certificates being issued finish on shutdown ([a0f1073](https://github.com/JeffResc/AuthStep/commit/a0f107349110641d17ef763dafe8f2f61d846799))
* **notify:** do not send an email again when the connection drops after the server accepted it ([9b242b3](https://github.com/JeffResc/AuthStep/commit/9b242b3bc1bd0ebe59ebf64e17009e34d78c46fe))
* **notify:** do not send an email again when the connection drops after the server accepted it ([34e71d5](https://github.com/JeffResc/AuthStep/commit/34e71d51cacbb2647d6fdd692a2da318d8477dc0))
* **scep:** give the notify webhook a larger body limit than the challenge webhook ([a18ef29](https://github.com/JeffResc/AuthStep/commit/a18ef2935a31ecaf5e7ee6c7b77538230600748e))
* **scep:** give the SCEP notify webhook a larger body limit than the challenge webhook ([8bb033c](https://github.com/JeffResc/AuthStep/commit/8bb033cdcde61c0d496b2141884b68a6c0ae3b14))
* **scep:** keep notify processing alive when the SCEP client disconnects ([fad95db](https://github.com/JeffResc/AuthStep/commit/fad95db2e1d412a1edddabc96ed9df1fb460ef02))
* **scep:** keep notify processing alive when the SCEP client disconnects ([c170327](https://github.com/JeffResc/AuthStep/commit/c1703278e7beffe3760a76243967ea7b3b0ff676))
* **scep:** keep the enrolment request usable when the profile signing key cannot be read ([0b87b9d](https://github.com/JeffResc/AuthStep/commit/0b87b9d1aae01227b4dbb497987b1679787b84f3))
* **scep:** keep the enrolment request usable when the profile signing key cannot be read ([8cfa79f](https://github.com/JeffResc/AuthStep/commit/8cfa79fb0fa61f2b754c3a11df83a6636cc61b98))
* **scep:** reject and revoke a certificate whose identity does not match the enrolment ([274187b](https://github.com/JeffResc/AuthStep/commit/274187b69b1aaf800debcaa000b8798741223da3))
* **scep:** reject and revoke an issued certificate whose identity does not match the enrolment ([91af783](https://github.com/JeffResc/AuthStep/commit/91af7831dc997f4d4b1ac57c9da2c6041ed8678a))
* **store:** count a pending SCEP enrolment against the limit while its challenge is valid ([b67c348](https://github.com/JeffResc/AuthStep/commit/b67c3484e1a711a449e155591546eb5e14322593))
* **store:** count a pending SCEP enrolment against the user limit while its challenge is still valid ([f669560](https://github.com/JeffResc/AuthStep/commit/f66956062eb3a1cb423ec403ca275b74f45b68ad))
* **store:** wait for the database lock instead of failing transactions at once ([9d6a786](https://github.com/JeffResc/AuthStep/commit/9d6a786f604f026671e00da08230a9a313d9bf38))
* **store:** wait for the database lock instead of failing transactions at once ([b344e6b](https://github.com/JeffResc/AuthStep/commit/b344e6b20973aee0462f0f7aa191a0240ed2134f))
* **web:** announce certificate progress and move focus to the result when the certificate is ready ([00fa31e](https://github.com/JeffResc/AuthStep/commit/00fa31eb0efc6c5b2c4b28bb5bf5771ecdf93621))
* **web:** announce certificate progress and move focus to the result when the certificate is ready ([b02c047](https://github.com/JeffResc/AuthStep/commit/b02c04776f740a36691a6b630e46af3301f54f12))
* **web:** do not consume the Apple profile or TV link on a speculative GET ([c832166](https://github.com/JeffResc/AuthStep/commit/c83216612fc0a7d3bcfe908c23f3251f5419276c))
* **web:** do not consume the Apple profile or TV link on a speculative GET ([68a8ba4](https://github.com/JeffResc/AuthStep/commit/68a8ba4b4b31a9df92521c6cdca19956dfce8bb5))
* **web:** finish and audit revocations even if the browser disconnects ([e424c9c](https://github.com/JeffResc/AuthStep/commit/e424c9cd33b6d1f88c6f84ebb729ad25eeea7797))
* **web:** finish and audit revocations even if the browser disconnects ([d74580b](https://github.com/JeffResc/AuthStep/commit/d74580b5a7946c7c3f19159927c70d636e08f80f))
* **web:** name the device in certificate actions, label table headers and let wide tables scroll ([30f12fc](https://github.com/JeffResc/AuthStep/commit/30f12fce8f593a5b57828f4b7f11f5928155291f))
* **web:** name the device in certificate actions, label table headers and let wide tables scroll ([e5d5a0c](https://github.com/JeffResc/AuthStep/commit/e5d5a0cf6ff3f57e993e84c4fee155da2491aa7a))
* **web:** raise the contrast of danger buttons, waiting statuses and input borders to the WCAG AA minimums ([a73fb1a](https://github.com/JeffResc/AuthStep/commit/a73fb1a962605ff62167968c9b572810f5cfc0f6))
* **web:** raise the contrast of danger buttons, waiting statuses and input borders to the WCAG AA minimums ([a071d93](https://github.com/JeffResc/AuthStep/commit/a071d93d2085e56ac6ec296dfd1f7904dfd3534c))
* **web:** record an issued certificate even if the browser disconnects ([5add283](https://github.com/JeffResc/AuthStep/commit/5add283b7151b0db8537ce00b356b33ec2f89cdc))
* **web:** record an issued certificate even if the browser disconnects ([b328914](https://github.com/JeffResc/AuthStep/commit/b328914ad452146de49b6bcd2694bd478d45046b))
* **web:** return to the start page after signing in again from a form-only address ([d2bc171](https://github.com/JeffResc/AuthStep/commit/d2bc171f3ef2cbee421fc8ccac729482d297b48a))
* **web:** return to the start page after signing in again from a form-only address ([f4110e8](https://github.com/JeffResc/AuthStep/commit/f4110e83036decc6d8a9d37074bbd1cce008be7b))
* **web:** show device name and limit errors beside the field and keep the input ([2489d16](https://github.com/JeffResc/AuthStep/commit/2489d162c69be5f483f10402d79bab1535308104))
* **web:** show device name and limit errors beside the field and keep the input ([07f6519](https://github.com/JeffResc/AuthStep/commit/07f651915e1cf9bd9e84b0f6b186788a8667fc4c))
* **web:** show pending Apple enrolments on the admin page and offer a revoke control ([0a5b7a1](https://github.com/JeffResc/AuthStep/commit/0a5b7a12aeb8a2b9208359bcaf932ca254c7ac6f))
* **web:** show pending Apple enrolments on the admin page and offer a revoke control ([420fcb0](https://github.com/JeffResc/AuthStep/commit/420fcb09a33200eabac35fe114b088504f283093))
* **web:** show the styled error page for unknown addresses and wrong methods ([b487da0](https://github.com/JeffResc/AuthStep/commit/b487da07b6b579b1457924c12a6b3e331468d26b))
* **web:** show the styled error page for unknown addresses and wrong methods ([f3fc0c4](https://github.com/JeffResc/AuthStep/commit/f3fc0c4c45739922c8b42f557668fbcdd4e397f2))


### Miscellaneous

* **deps:** update actions/setup-go digest to d8cbb80 ([#50](https://github.com/JeffResc/AuthStep/issues/50)) ([b7f05a2](https://github.com/JeffResc/AuthStep/commit/b7f05a28d2e4c23114b0815f70e090f322b1f85f))
* **deps:** update actions/setup-node digest to 8fccf15 ([#53](https://github.com/JeffResc/AuthStep/issues/53)) ([d580bae](https://github.com/JeffResc/AuthStep/commit/d580bae64f9bd08c5989325cb757a5026279eaed))
* **deps:** update codecov/codecov-action digest to 84b9289 ([#66](https://github.com/JeffResc/AuthStep/issues/66)) ([05d9e8a](https://github.com/JeffResc/AuthStep/commit/05d9e8a70c4347aa96859f26af0ee11444ab3edf))
* **deps:** update dependency helm to v4.3.3 ([#56](https://github.com/JeffResc/AuthStep/issues/56)) ([8b9578e](https://github.com/JeffResc/AuthStep/commit/8b9578eef7f567f2d2f95ee92dbd6384192274e5))
* **deps:** update go-toolchain ([9317c29](https://github.com/JeffResc/AuthStep/commit/9317c29048d6f09b91860802d3b6ab1e49d1db30))
* **deps:** update go-toolchain ([02b6b14](https://github.com/JeffResc/AuthStep/commit/02b6b14e5597a61f7b1649d3ac3b03a92283ae6c))
* **deps:** update golangci/golangci-lint-action action to v10 ([9bd3b5e](https://github.com/JeffResc/AuthStep/commit/9bd3b5e1ddff3f35cf0d688d56b2d74d82ed3d8b))
* **deps:** update golangci/golangci-lint-action action to v10 ([b7ff711](https://github.com/JeffResc/AuthStep/commit/b7ff711c84a588acb9d016c106edcad8adcaa8b1))
* **deps:** update googleapis/release-please-action digest to 27f1e90 ([#64](https://github.com/JeffResc/AuthStep/issues/64)) ([7e92ee6](https://github.com/JeffResc/AuthStep/commit/7e92ee6cd0c482c8a92a35f7f692b92c6607d762))
* **deps:** update googleapis/release-please-action digest to 551209b ([85c993c](https://github.com/JeffResc/AuthStep/commit/85c993c35f54c9cc092a50433fb257a2fa7f2fcf))
* **deps:** update googleapis/release-please-action digest to 551209b ([5c6e41d](https://github.com/JeffResc/AuthStep/commit/5c6e41d1ad42eb60aee6d1b9dc2b50ba515acf75))
* **deps:** update helm release step-certificates to v1.31.0 ([#60](https://github.com/JeffResc/AuthStep/issues/60)) ([da95c69](https://github.com/JeffResc/AuthStep/commit/da95c6959a0ad201cfcda20ed0b1a950b6be704d))
* **deps:** update litestream/litestream docker tag to v0.5.21 ([2336ba1](https://github.com/JeffResc/AuthStep/commit/2336ba16e23bce12319e0d61269333ab9d7c0ddc))
* **deps:** update litestream/litestream docker tag to v0.5.21 ([ba7a2d8](https://github.com/JeffResc/AuthStep/commit/ba7a2d8ac02660620e1790990cfa85d3020a4be7))
* go mod tidy ([f40fdea](https://github.com/JeffResc/AuthStep/commit/f40fdea5024fb82c12c23f8331071a8e11a8cbc2))
* **renovate:** automerge non-major updates once CI passes ([9838662](https://github.com/JeffResc/AuthStep/commit/9838662e5a02ad7d7be9f1fe610cd976f52b0b7c))
* **renovate:** automerge non-major updates once CI passes ([350c0b9](https://github.com/JeffResc/AuthStep/commit/350c0b9050a1e6c611c801e0cd5d4f31a646c5ad))
* **renovate:** copy the automerge rules in instead of extending nix-common ([044069d](https://github.com/JeffResc/AuthStep/commit/044069d37404d7953818779899362d23fa2abf7c))
* **renovate:** copy the automerge rules in instead of extending nix-common ([4ca3f8c](https://github.com/JeffResc/AuthStep/commit/4ca3f8c9d6efcb7e6f9ebd32df65ca9ea9784fc7))

## [0.1.5](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.4...authstep-v0.1.5) (2026-11-13)


### Bug Fixes

* **admin:** cancel pending SCEP enrolments when revoking all certificates ([b9a7d6e](https://github.com/JeffResc/AuthStep/commit/b9a7d6e6b5dc392f159247396afe9558a797e7b1))
* **admin:** cancel pending SCEP enrolments when revoking all certificates ([398e2b3](https://github.com/JeffResc/AuthStep/commit/398e2b30e74f5fb304156030cd022cd99f447936))
* **audit:** ignore non-IP forwarded hops and document narrow trusted proxies ([1be0d98](https://github.com/JeffResc/AuthStep/commit/1be0d9857bf844756cfe0d7df818538c4b9f19e6))
* **audit:** ignore non-IP forwarded hops and document narrow trusted proxies ([003a256](https://github.com/JeffResc/AuthStep/commit/003a256328cee9d586574fa260c75f2cae9f9054))
* **deps:** update Go to 1.26.11 to fix GO-2026-6859 in net/http ([3641da2](https://github.com/JeffResc/AuthStep/commit/3641da28ec1911d563263f276b85a71eef371544))
* **deps:** update Go to 1.26.11 to fix GO-2026-6859 in net/http ([b49822e](https://github.com/JeffResc/AuthStep/commit/b49822e8070669e725099300025cb0c9215f2673))
* **scep:** deny same-transaction challenge replay once the enrolment is no longer issuing ([7031d27](https://github.com/JeffResc/AuthStep/commit/7031d278b0206edb4aeff894eb82b81f54c6c75d))
* **scep:** deny same-transaction challenge replay once the enrolment is no longer issuing ([06cc10e](https://github.com/JeffResc/AuthStep/commit/06cc10ec93977546a4352b32585bc574adc1b754))


### Miscellaneous

* **deps:** update dependency helm to v4.3.2 ([c68ad4a](https://github.com/JeffResc/AuthStep/commit/c68ad4adc0fea50af5df2827c0fa0028421f74b4))
* **deps:** update dependency helm to v4.3.2 ([ad8da9b](https://github.com/JeffResc/AuthStep/commit/ad8da9b0a2cbf060034c58f8fa4be6982407e072))
* **deps:** update go module directive to v1.27.4 ([993b6a4](https://github.com/JeffResc/AuthStep/commit/993b6a405bf667bbc5c4ea5f85a216dc12d1a4be))
* **deps:** update go module directive to v1.27.4 ([7167d40](https://github.com/JeffResc/AuthStep/commit/7167d40baae8e74f65155443d569e95bbeba4196))
* **deps:** update golang docker tag to v1.27.4 ([0a1d2d3](https://github.com/JeffResc/AuthStep/commit/0a1d2d38c979c52a1e1c330c79cceed7e846a275))
* **deps:** update golang docker tag to v1.27.4 ([51e6ee0](https://github.com/JeffResc/AuthStep/commit/51e6ee09eed718027e5cb4fcbd668a59ea346e15))

## [0.1.4](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.3...authstep-v0.1.4) (2026-11-10)


### Bug Fixes

* **web:** download new certificate files as normal files on iOS ([e6d9178](https://github.com/JeffResc/AuthStep/commit/e6d91781c2ad9371f08424ac6f9036178b125cbb))
* **web:** serve new certificate downloads as octet-stream so iOS saves them to Files instead of opening them as profiles ([bfa8ac7](https://github.com/JeffResc/AuthStep/commit/bfa8ac74d41061f007ba77961f2045885958324c))

## [0.1.3](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.2...authstep-v0.1.3) (2026-11-10)


### Features

* **auth:** make the email_verified check optional with oidc.requireEmailVerified ([50055fb](https://github.com/JeffResc/AuthStep/commit/50055fbf5dc34bbc2f8cecd74f5f2a4da80b9837))
* **auth:** make the email_verified check optional with oidc.requireEmailVerified ([f30e382](https://github.com/JeffResc/AuthStep/commit/f30e38237879ddb4fab1d1084639a1d2c6e67565))


### Bug Fixes

* **deps:** update module golang.org/x/oauth2 to v0.38.0 ([ca70995](https://github.com/JeffResc/AuthStep/commit/ca709952e4341a121368d7165762ba7679c9f137))
* **deps:** update module golang.org/x/oauth2 to v0.38.0 ([20daa00](https://github.com/JeffResc/AuthStep/commit/20daa003420be6773458806820aa0209e3dc3d13))


### Miscellaneous

* **deps:** update azure/setup-helm digest to 2f5e7bc ([85a554c](https://github.com/JeffResc/AuthStep/commit/85a554cc79e0d788dc4863c9a9c6f06d81ebe597))
* **deps:** update azure/setup-helm digest to 2f5e7bc ([a13a814](https://github.com/JeffResc/AuthStep/commit/a13a81400edfb3e95595b3456d31d787eaac1a71))

## [0.1.2](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.1...authstep-v0.1.2) (2026-11-08)


### Features

* **helm:** read the OIDC client ID from an existing Secret via oidc.clientIDSecret ([0fd9cfd](https://github.com/JeffResc/AuthStep/commit/0fd9cfde999fe71cb87db89b6a798868ea3e51ed))

## [0.1.1](https://github.com/JeffResc/AuthStep/compare/authstep-v0.1.0...authstep-v0.1.1) (2026-11-08)


### Features

* **smtp:** allow plaintext SMTP to relays without STARTTLS ([142c49f](https://github.com/JeffResc/AuthStep/commit/142c49fef5593838a9622f6bf6b742759e00ce9b))
* **smtp:** allow plaintext SMTP to relays without STARTTLS via the smtp.allowPlaintext helm value ([ba96b64](https://github.com/JeffResc/AuthStep/commit/ba96b64736a78212ce117ac9f9cf73b0aba07897))


### Bug Fixes

* **ci:** tag release container images with the version number ([ff653c2](https://github.com/JeffResc/AuthStep/commit/ff653c2ce42fa47f68346a5747a2e51a7fc35b00))
* **ci:** tag release container images with the version number ([f275baf](https://github.com/JeffResc/AuthStep/commit/f275baffaa3431399ee20f4f0cdd88be5e52f3dc))


### Miscellaneous

* **release:** remove the release-as 0.1.0 pin from the release-please config ([b991446](https://github.com/JeffResc/AuthStep/commit/b991446ccfdb62f789fe68bf5169f0c091c60a1c))

## 0.1.0 (2026-11-08)


### Features

* add Apple TV enrolment through one-time links, cancellation of pending Apple requests, a .pfx download and OS-based device name examples ([eedd2cd](https://github.com/JeffResc/AuthStep/commit/eedd2cd8dce2a2dd9709ccbba451d13c1ed584ee))
* add AuthStep self-service client certificate service backed by step-ca with Helm chart and docs ([7b071e8](https://github.com/JeffResc/AuthStep/commit/7b071e851985c896ccfd479abdaeaee81ab04d85))
* show pending Apple enrolments, return to the original page after sign-in, trust the AuthStep root for SMTP and add a k3d demo with optional Cloudflare tunnels ([2002d5e](https://github.com/JeffResc/AuthStep/commit/2002d5e116246938eac06ffeeadfc4021f2f6c7c))


### Bug Fixes

* **deps:** update module go.step.sm/crypto to v0.92.0 ([3fd035a](https://github.com/JeffResc/AuthStep/commit/3fd035a0491784fc9d3c4eb20f522b3349cd2708))
* **deps:** update module go.step.sm/crypto to v0.92.0 ([6378ba8](https://github.com/JeffResc/AuthStep/commit/6378ba88033c036528ad9490cc79e6229f1e3b7c))
* **deps:** update module modernc.org/sqlite to v1.62.0 ([d7e1de4](https://github.com/JeffResc/AuthStep/commit/d7e1de479fc1095cf8050fa141e80accb884390c))
* **deps:** update module modernc.org/sqlite to v1.62.0 ([203ebac](https://github.com/JeffResc/AuthStep/commit/203ebacb023de541e68a65ec798ec753e3f7034c))
* **deps:** use Serialize for JWTs now that go.step.sm/crypto v0.92.0 wraps go-jose v4 ([4005449](https://github.com/JeffResc/AuthStep/commit/4005449317d241809e4ea34830b0aabfd413298b))


### Miscellaneous

* **deps:** update codecov/codecov-action digest to 303a32d ([0ee4eb5](https://github.com/JeffResc/AuthStep/commit/0ee4eb5efbbef19528bac241540e3705dc390f0d))
* **deps:** update codecov/codecov-action digest to 303a32d ([cefc106](https://github.com/JeffResc/AuthStep/commit/cefc1060f2d31334f67872ab67f23bf3e70468d5))
* **deps:** update docker/build-push-action digest to c3c9e26 ([1e87bc9](https://github.com/JeffResc/AuthStep/commit/1e87bc9cfda13d84eed7f2f261b8b5b870e77f31))
* **deps:** update docker/build-push-action digest to c3c9e26 ([8d646db](https://github.com/JeffResc/AuthStep/commit/8d646db8e91c887205e48a209977e9846ff8b81a))
* **deps:** update docker/login-action digest to 8aa5831 ([a47721b](https://github.com/JeffResc/AuthStep/commit/a47721b878571ebb5cf6381ddb225af755744a5f))
* **deps:** update docker/login-action digest to 8aa5831 ([4ee49a8](https://github.com/JeffResc/AuthStep/commit/4ee49a871d396701d91f36ff97a442f012f745e9))
* **deps:** update docker/setup-buildx-action digest to f87e599 ([54a4618](https://github.com/JeffResc/AuthStep/commit/54a4618fb7df9c6117601806e7a9e11e35822c3f))
* **deps:** update docker/setup-buildx-action digest to f87e599 ([ba990d8](https://github.com/JeffResc/AuthStep/commit/ba990d82fa8990aa6464cb47784c58df56e34ee6))
* **deps:** update docker/setup-qemu-action digest to 9901266 ([70a2ed5](https://github.com/JeffResc/AuthStep/commit/70a2ed5b989d8808789787b60db10cb1f1bc8e67))
* **deps:** update docker/setup-qemu-action digest to 9901266 ([65742c8](https://github.com/JeffResc/AuthStep/commit/65742c8e83a89e5d72e63e7d5af91ab8484536df))
* **deps:** update golang docker tag to v1.27.3 ([9f3c604](https://github.com/JeffResc/AuthStep/commit/9f3c6044157c08f1167b5318517d00d32429f424))
* **deps:** update golang docker tag to v1.27.3 ([0c76661](https://github.com/JeffResc/AuthStep/commit/0c766615124ce8455899283b12d7e7b9976c7510))
* **deps:** update litestream/litestream docker tag to v0.5.18 ([c5c3d63](https://github.com/JeffResc/AuthStep/commit/c5c3d63f2790a89d03f4df9e16ed23ad7567fc43))
* **deps:** update litestream/litestream docker tag to v0.5.18 ([25e872a](https://github.com/JeffResc/AuthStep/commit/25e872af40db9db22f2543eef9d81e1fd46f0c17))
* merge main into the go.step.sm/crypto update ([efa0a40](https://github.com/JeffResc/AuthStep/commit/efa0a40cb7d471dc59a0b0ac645171b71131c1aa))
