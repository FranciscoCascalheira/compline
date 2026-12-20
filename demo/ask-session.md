# Inspection session: zigbee2mqtt 2.14.2

Evidence manifest SHA-256 `b332edba7c2588efca8466d9c3a8e69600538793357a49729a8cd3c332cc7975`, commit `5c0c1c60078e`. Model `claude-opus-5-5 (replayed)`, at most 12 records per question. Session log: 6 questions, hash chain intact.

## 1. Which shipped components have known vulnerabilities, and which versions fix them?

The records show known vulnerabilities in two shipped components, fast-uri 3.1.6 and ip-address 10.7.0 [R33, R36, R38, R39, R40, R41, R44, R45, R46, R47]. For fast-uri 3.1.6, CVE-2026-84394 and CVE-2026-84292 (both High) are fixed in 3.1.7, CVE-2026-86472 (Medium) is fixed in 3.1.8, and CVE-2026-110306 and CVE-2026-110180 (Medium) and CVE-2026-110725 and CVE-2026-110095 (Low) are fixed in 3.1.9 [R33, R38, R41, R44, R45, R46, R47]. For ip-address 10.7.0, CVE-2026-101912 and CVE-2026-101911 (both Medium) are fixed in 10.7.1, and CVE-2026-111997 (Medium) is fixed in 10.7.4 [R36, R39, R40]. According to the Annex VII point 2b summary, 0 of the 18 CVE identifiers are in the CISA Known Exploited Vulnerabilities catalogue (version 2026.10.23), and 18 of the 18 matches have a fixed version available upstream [R6, R7]. The summary refers to 18 matches, but only some of them are itemised in the records provided, so the remaining components and fix versions cannot be identified from this evidence [R6, R7].

Cited:

- `R33` vuln, grype.json /matches/3: Known vulnerability CVE-2026-84394 in fast-uri 3.1.6 (shipped with the product): severity High; fix fixed in 3.1.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.0038 on 2026-10-24; advisory GHSA-58mr-gqgx-xq4g.
- `R36` vuln, grype.json /matches/6: Known vulnerability CVE-2026-101912 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.1; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.0037 on 2026-10-24; advisory GHSA-j6r3-76f7-8jcv.
- `R38` vuln, grype.json /matches/8: Known vulnerability CVE-2026-84292 in fast-uri 3.1.6 (shipped with the product): severity High; fix fixed in 3.1.7; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00239 on 2026-10-24; advisory GHSA-qw65-cvwx-89v3.
- `R39` vuln, grype.json /matches/9: Known vulnerability CVE-2026-101911 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.1; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00301 on 2026-10-24; advisory GHSA-h3mg-xc3c-68pw.
- `R40` vuln, grype.json /matches/10: Known vulnerability CVE-2026-111997 in ip-address 10.7.0 (shipped with the product): severity Medium; fix fixed in 10.7.4; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00253 on 2026-10-24; advisory GHSA-rxp7-6hxx-x8q5.
- `R41` vuln, grype.json /matches/11: Known vulnerability CVE-2026-86472 in fast-uri 3.1.6 (shipped with the product): severity Medium; fix fixed in 3.1.8; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00253 on 2026-10-24; advisory GHSA-hrr3-gc8f-f4qj.
- `R44` vuln, grype.json /matches/14: Known vulnerability CVE-2026-110306 in fast-uri 3.1.6 (shipped with the product): severity Medium; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00204 on 2026-10-24; advisory GHSA-w74x-v6f9-j3xg.
- `R45` vuln, grype.json /matches/15: Known vulnerability CVE-2026-110180 in fast-uri 3.1.6 (shipped with the product): severity Medium; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00208 on 2026-10-24; advisory GHSA-wjr9-j795-jxcr.
- `R46` vuln, grype.json /matches/16: Known vulnerability CVE-2026-110725 in fast-uri 3.1.6 (shipped with the product): severity Low; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00254 on 2026-10-24; advisory GHSA-333x-w4r6-6crp.
- `R47` vuln, grype.json /matches/17: Known vulnerability CVE-2026-110095 in fast-uri 3.1.6 (shipped with the product): severity Low; fix fixed in 3.1.9; not in the CISA KEV catalogue version 2026.10.23; EPSS 0.00232 on 2026-10-24; advisory GHSA-xhq7-xmqj-769h.
- `R6` claim, grype.json sha256 cd3fb2cbaff3: Annex VII point 2b: 18 of the 18 matches have a fixed version available upstream.
- `R7` claim, grype.json sha256 cd3fb2cbaff3: Annex VII point 2b: 0 of the 18 CVE identifiers are in the CISA Known Exploited Vulnerabilities catalogue (version 2026.10.23). The catalogue is a public signal of exploitation, not the Article 14 test, which starts when the manufacturer becomes aware.

<sub>2026-12-20T15:05:28+00:00 · 1 model call(s) · line hash `274905cf5dc38bd4`</sub>

## 2. Are any of them in the CISA Known Exploited Vulnerabilities catalogue?

No, none of the 18 CVE identifiers is in the CISA Known Exploited Vulnerabilities catalogue, version 2026.10.23 [R7]. This includes the vulnerabilities in components shipped with the product: CVE-2026-84394 and CVE-2026-84292 in fast-uri 3.1.6, and CVE-2026-101912, CVE-2026-101911 and CVE-2026-111997 in ip-address 10.7.0 [R33, R38, R36, R39, R40]. It also includes the development-only components, vite 7.3.6 and @vitest/mocker 4.1.11, which are not in the product [R30, R31, R32, R35, R42, R37]. The catalogue is only a public signal of exploitation and is not the Article 14 test, which starts when the manufacturer becomes aware [R7].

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

<sub>2026-12-20T15:05:28+00:00 · 1 model call(s) · line hash `e10fafa42bc6f804`</sub>

## 3. Does the container image run the program as root?

The records do not show whether the image actually runs as root, but static analysis flags that it may [R367, R368]. At commit 5c0c1c60078e, a high-severity "missing-user" finding at docker/Dockerfile:61 states that by not specifying a USER, a program in the container may run as 'root' [R368]. A related high-severity "missing-user-entrypoint" finding at docker/Dockerfile:60 in the same commit states the same risk [R367]. Separately, the manufacturer's "Securing the installation" guidance tells users to run the product under a dedicated unprivileged user [R19]. These records do not say whether the manufacturer has confirmed, fixed or justified the two Dockerfile findings [R367, R368].

Cited:

- `R367` code, docker/Dockerfile:60 at commit 5c0c1c60078e: Static analysis finding missing-user-entrypoint (high) at docker/Dockerfile:60, commit 5c0c1c60078e: By not specifying a USER, a program in the container may run as 'root'.
- `R368` code, docker/Dockerfile:61 at commit 5c0c1c60078e: Static analysis finding missing-user (high) at docker/Dockerfile:61, commit 5c0c1c60078e: By not specifying a USER, a program in the container may run as 'root'.
- `R19` claim, https://www.zigbee2mqtt.io/guide/installation/14_securing.html (retrieved 2026-10-26): Annex VII point 1d: User information and instructions: Security guidance for users is published as "Securing the installation": run under a dedicated unprivileged user, restrict access to the data directory and to configuration.yaml (chmod 600), keep credentials in a separate secrets file, do not expose the MQTT broker publicly, keep the host and Zigbee2MQTT updated. The page gives no end-of-support date and no vulnerability reporting contact.

<sub>2026-12-20T15:05:28+00:00 · 2 model call(s) · line hash `1d3c5b4de3c6a33c`</sub>

## 4. How can someone report a vulnerability in this product?

Vulnerability reports can be sent privately with the "Report a vulnerability" button on the repository's security page [R22]. No coordinated vulnerability disclosure policy is published, and the repository's security page says "No security policy detected" [R21]. The user-facing security guidance page "Securing the installation" gives no vulnerability reporting contact [R19].

Cited:

- `R22` claim, https://github.com/Koenkk/zigbee2mqtt/security/policy (retrieved 2026-10-26): Annex VII point 2b: Vulnerability reporting contact: Reports can be sent privately with the "Report a vulnerability" button on the repository's security page.
- `R21` claim, https://github.com/Koenkk/zigbee2mqtt/security/policy (retrieved 2026-10-26): Annex VII point 2b: Coordinated vulnerability disclosure policy: None published. The repository's security page says "No security policy detected".
- `R19` claim, https://www.zigbee2mqtt.io/guide/installation/14_securing.html (retrieved 2026-10-26): Annex VII point 1d: User information and instructions: Security guidance for users is published as "Securing the installation": run under a dedicated unprivileged user, restrict access to the data directory and to configuration.yaml (chmod 600), keep credentials in a separate secrets file, do not expose the MQTT broker publicly, keep the host and Zigbee2MQTT updated. The page gives no end-of-support date and no vulnerability reporting contact.

<sub>2026-12-20T15:05:28+00:00 · 1 model call(s) · line hash `6107f7117cfc18da`</sub>

## 5. What is the support period of the product?

The manufacturer has not stated a support period: the Annex VII point 4 question (Q-4), asking for the support period and the factors used to set it (expected time in use, component support, user expectations), is marked PENDING [R26]. The published user security guidance, "Securing the installation", also gives no end-of-support date [R19].

Cited:

- `R26` claim, no source: not answered yet: Annex VII point 4: PENDING (Q-4): What is the support period, and what did you take into account to set it (expected time in use, component support, what users expect)?
- `R19` claim, https://www.zigbee2mqtt.io/guide/installation/14_securing.html (retrieved 2026-10-26): Annex VII point 1d: User information and instructions: Security guidance for users is published as "Securing the installation": run under a dedicated unprivileged user, restrict access to the data directory and to configuration.yaml (chmod 600), keep credentials in a separate secrets file, do not expose the MQTT broker publicly, keep the host and Zigbee2MQTT updated. The page gives no end-of-support date and no vulnerability reporting contact.

<sub>2026-12-20T15:05:29+00:00 · 1 model call(s) · line hash `e99b26ed597eb2ba`</sub>

## 6. Which notified body assessed the product?

Not in the evidence. The interview question that would answer it: none in the bank; add one.

<sub>2026-12-20T15:05:29+00:00 · 1 model call(s) · line hash `3b7e6a359b0b5d6e`</sub>

Last line hash, for the engineer's signature: `3b7e6a359b0b5d6e270933a8a2b1cac3fb126691637b3e7ea32f6c78a3bdd124`
