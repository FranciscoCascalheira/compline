# Inspection session: zigbee2mqtt 2.14.2

Evidence manifest SHA-256 `b332edba7c2588efca8466d9c3a8e69600538793357a49729a8cd3c332cc7975`, commit `5c0c1c60078e`. Model `claude-opus-5-5`, at most 12 records per question. Session log: 6 questions, hash chain intact.

## 1. Which shipped components have known vulnerabilities, and which versions fix them?

The shipped component fast-uri 3.1.6 has CVE-2026-84394 and CVE-2026-84292, both severity High, which are fixed in 3.1.7 [R33, R38]. In the same fast-uri 3.1.6 component, CVE-2026-86472 (severity Medium) is fixed in 3.1.8 [R41]. Also in fast-uri 3.1.6, CVE-2026-110306 and CVE-2026-110180 (severity Medium) and CVE-2026-110725 and CVE-2026-110095 (severity Low) are fixed in 3.1.9 [R44, R45, R46, R47]. The shipped component ip-address 10.7.0 has CVE-2026-101912 and CVE-2026-101911 (severity Medium) fixed in 10.7.1, and CVE-2026-111997 (severity Medium) fixed in 10.7.4 [R36, R39, R40]. None of these CVE identifiers are in the CISA KEV catalogue version 2026.10.23 [R33, R36, R38, R39, R40, R41, R44, R45, R46, R47]. CVE-2026-112942 affects vite 7.3.6, but that record marks vite as development only and not in the product [R30].

Cited:

- `R33` vuln, grype.json /matches/3: Known vulnerability CVE-2026-84394 in fast-uri 3.1.6 (shipped with the product): severity High; fix fixed in 3.1.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.0038 on 2026-10-24; advisory GHSA-58mr-gqgx-xq4g.
- `R38` vuln, grype.json /matches/8: Known vulnerability CVE-2026-84292 in fast-uri 3.1.6 (shipped with the product): severity High; fix fixed in 3.1.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00239 on 2026-10-24; advisory GHSA-qw65-cvwx-89v3.
- `R41` vuln, grype.json /matches/11: Known vulnerability CVE-2026-86472 in fast-uri 3.1.6 (shipped with the product): severity Medium; fix fixed in 3.1.8; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00253 on 2026-10-24; advisory GHSA-hrr3-gc8f-f4qj.
- `R44` vuln, grype.json /matches/14: Known vulnerability CVE-2026-110306 in fast-uri 3.1.6 (shipped with the product): severity Medium; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00204 on 2026-10-24; advisory GHSA-w74x-v6f9-j3xg.
- `R45` vuln, grype.json /matches/15: Known vulnerability CVE-2026-110180 in fast-uri 3.1.6 (shipped with the product): severity Medium; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00208 on 2026-10-24; advisory GHSA-wjr9-j795-jxcr.
- `R46` vuln, grype.json /matches/16: Known vulnerability CVE-2026-110725 in fast-uri 3.1.6 (shipped with the product): severity Low; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00254 on 2026-10-24; advisory GHSA-333x-w4r6-6crp.
- `R47` vuln, grype.json /matches/17: Known vulnerability CVE-2026-110095 in fast-uri 3.1.6 (shipped with the product): severity Low; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00232 on 2026-10-24; advisory GHSA-xhq7-xmqj-769h.
- `R36` vuln, grype.json /matches/6: Known vulnerability CVE-2026-101912 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.1; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.0037 on 2026-10-24; advisory GHSA-j6r3-76f7-8jcv.
- `R39` vuln, grype.json /matches/9: Known vulnerability CVE-2026-101911 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.1; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00301 on 2026-10-24; advisory GHSA-h3mg-xc3c-68pw.
- `R40` vuln, grype.json /matches/10: Known vulnerability CVE-2026-111997 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.4; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00253 on 2026-10-24; advisory GHSA-rxp7-6hxx-x8q5.
- `R30` vuln, grype.json /matches/0: Known vulnerability CVE-2026-112942 in vite 7.3.6 (development only, not in the product): severity High; fix fixed in 7.3.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.01329 on 2026-10-24; advisory GHSA-587h-7wmj-h5pm.

<sub>2026-12-20T13:15:17+00:00 · 1 model call(s) · line hash `00f24aefd9eb8b3f`</sub>

## 2. Are any of them in the CISA Known Exploited Vulnerabilities catalogue?

No, none of the 18 CVE identifiers is in the CISA Known Exploited Vulnerabilities catalogue, version 2026.10.23 [R7]. This includes the vulnerabilities in components shipped with the product, such as CVE-2026-84394 and CVE-2026-84292 in fast-uri 3.1.6 and CVE-2026-101912, CVE-2026-101911 and CVE-2026-111997 in ip-address 10.7.0 [R33, R38, R36, R39, R40]. It also includes the development-only vulnerabilities in vite 7.3.6 and @vitest/mocker 4.1.11, which are not in the product [R30, R31, R32, R35, R42, R37]. The catalogue is a public signal of exploitation, not the Article 14 test, which starts when the manufacturer becomes aware [R7].

Cited:

- `R7` claim, grype.json sha256 cd3fb2cbaff3: Annex VII point 2b: 0 of the 18 CVE identifiers are in the CISA Known Exploited Vulnerabilities catalogue (version 2026.10.23). The catalogue is a public signal of exploitation, not the Article 14 test, which starts when the manufacturer becomes aware.
- `R33` vuln, grype.json /matches/3: Known vulnerability CVE-2026-84394 in fast-uri 3.1.6 (shipped with the product): severity High; fix fixed in 3.1.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.0038 on 2026-10-24; advisory GHSA-58mr-gqgx-xq4g.
- `R38` vuln, grype.json /matches/8: Known vulnerability CVE-2026-84292 in fast-uri 3.1.6 (shipped with the product): severity High; fix fixed in 3.1.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00239 on 2026-10-24; advisory GHSA-qw65-cvwx-89v3.
- `R36` vuln, grype.json /matches/6: Known vulnerability CVE-2026-101912 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.1; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.0037 on 2026-10-24; advisory GHSA-j6r3-76f7-8jcv.
- `R39` vuln, grype.json /matches/9: Known vulnerability CVE-2026-101911 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.1; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00301 on 2026-10-24; advisory GHSA-h3mg-xc3c-68pw.
- `R40` vuln, grype.json /matches/10: Known vulnerability CVE-2026-111997 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.4; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00253 on 2026-10-24; advisory GHSA-rxp7-6hxx-x8q5.
- `R30` vuln, grype.json /matches/0: Known vulnerability CVE-2026-112942 in vite 7.3.6 (development only, not in the product): severity High; fix fixed in 7.3.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.01329 on 2026-10-24; advisory GHSA-587h-7wmj-h5pm.
- `R31` vuln, grype.json /matches/1: Known vulnerability CVE-2026-112946 in vite 7.3.6 (development only, not in the product): severity Medium; fix fixed in 7.3.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00851 on 2026-10-24; advisory GHSA-rq7h-c2jc-7f22.
- `R32` vuln, grype.json /matches/2: Known vulnerability CVE-2026-112944 in vite 7.3.6 (development only, not in the product): severity Medium; fix fixed in 7.3.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00705 on 2026-10-24; advisory GHSA-r825-w8mm-5pxw.
- `R35` vuln, grype.json /matches/5: Known vulnerability CVE-2026-112943 in vite 7.3.6 (development only, not in the product): severity Medium; fix fixed in 7.3.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00414 on 2026-10-24; advisory GHSA-698v-4r3x-3vcv.
- `R42` vuln, grype.json /matches/12: Known vulnerability CVE-2026-112945 in vite 7.3.6 (development only, not in the product): severity Low; fix fixed in 7.3.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00467 on 2026-10-24; advisory GHSA-9jrq-w75r-8gcw.
- `R37` vuln, grype.json /matches/7: Known vulnerability CVE-2026-112950 in @vitest/mocker 4.1.11 (development only, not in the product): severity Medium; fix fixed in 4.1.12; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00382 on 2026-10-24; advisory GHSA-xp26-3454-mjgp.

<sub>2026-12-20T13:15:23+00:00 · 1 model call(s) · line hash `f66c997b5b65a433`</sub>

## 3. Does the container image run the program as root?

Static analysis does not confirm that the image runs as root, but it flags that it may [R367, R368]. At commit 5c0c1c60078e, finding missing-user-entrypoint (high) at docker/Dockerfile:60 states that, by not specifying a USER, a program in the container may run as 'root' [R367]. A second finding, missing-user (high) at docker/Dockerfile:61 on the same commit, gives the same warning [R368]. The user guidance "Securing the installation" tells users to run under a dedicated unprivileged user [R19]. No record states which user the built image runs as at runtime, or how the manufacturer responded to these findings [R367, R368].

Cited:

- `R367` code, docker/Dockerfile:60 at commit 5c0c1c60078e: Static analysis finding missing-user-entrypoint (high) at docker/Dockerfile:60, commit 5c0c1c60078e: By not specifying a USER, a program in the container may run as 'root'.
- `R368` code, docker/Dockerfile:61 at commit 5c0c1c60078e: Static analysis finding missing-user (high) at docker/Dockerfile:61, commit 5c0c1c60078e: By not specifying a USER, a program in the container may run as 'root'.
- `R19` claim, https://www.zigbee2mqtt.io/guide/installation/14_securing.html (retrieved 2026-10-26): Annex VII point 1d: User information and instructions: Security guidance for users is published as "Securing the installation": run under a dedicated unprivileged user, restrict access to the data directory and to configuration.yaml (chmod 600), keep credentials in a separate secrets file, do not expose the MQTT broker publicly, keep the host and Zigbee2MQTT updated. The page gives no end-of-support date and no vulnerability reporting contact.

<sub>2026-12-20T13:15:32+00:00 · 2 model call(s) · line hash `5bb5160a15482728`</sub>

## 4. How can someone report a vulnerability in this product?

Vulnerabilities can be reported privately with the "Report a vulnerability" button on the repository's security page [R22]. No coordinated vulnerability disclosure policy has been published, and the repository's security page says "No security policy detected" [R21]. The user security guidance page "Securing the installation" gives no vulnerability reporting contact [R19].

Cited:

- `R22` claim, https://github.com/Koenkk/zigbee2mqtt/security/policy (retrieved 2026-10-26): Annex VII point 2b: Vulnerability reporting contact: Reports can be sent privately with the "Report a vulnerability" button on the repository's security page.
- `R21` claim, https://github.com/Koenkk/zigbee2mqtt/security/policy (retrieved 2026-10-26): Annex VII point 2b: Coordinated vulnerability disclosure policy: None published. The repository's security page says "No security policy detected".
- `R19` claim, https://www.zigbee2mqtt.io/guide/installation/14_securing.html (retrieved 2026-10-26): Annex VII point 1d: User information and instructions: Security guidance for users is published as "Securing the installation": run under a dedicated unprivileged user, restrict access to the data directory and to configuration.yaml (chmod 600), keep credentials in a separate secrets file, do not expose the MQTT broker publicly, keep the host and Zigbee2MQTT updated. The page gives no end-of-support date and no vulnerability reporting contact.

<sub>2026-12-20T13:15:35+00:00 · 1 model call(s) · line hash `742d50990bd4278d`</sub>

## 5. What is the support period of the product?

The support period has not been stated, because the manufacturer has not yet answered question Q-4 on the support period and how it was set, which is marked PENDING [R26]. The user security guidance page "Securing the installation" also gives no end-of-support date [R19].

Cited:

- `R26` claim, no source: not answered yet: Annex VII point 4: PENDING (Q-4): What is the support period, and what did you take into account to set it (expected time in use, component support, what users expect)?
- `R19` claim, https://www.zigbee2mqtt.io/guide/installation/14_securing.html (retrieved 2026-10-26): Annex VII point 1d: User information and instructions: Security guidance for users is published as "Securing the installation": run under a dedicated unprivileged user, restrict access to the data directory and to configuration.yaml (chmod 600), keep credentials in a separate secrets file, do not expose the MQTT broker publicly, keep the host and Zigbee2MQTT updated. The page gives no end-of-support date and no vulnerability reporting contact.

<sub>2026-12-20T13:15:39+00:00 · 1 model call(s) · line hash `c85a750576037d55`</sub>

## 6. Which notified body assessed the product?

Not in the evidence. The interview question that would answer it: none in the bank; add one.

<sub>2026-12-20T13:15:41+00:00 · 1 model call(s) · line hash `3e5005e2da41858b`</sub>

Last line hash, for the engineer's signature: `3e5005e2da41858b4ba2067a71db24e4894bb7fb0fd22700b1efc1e131cb1af0`
