# Changelog

Rendered by CI and committed back at the end of a release -- do not edit by
hand. Release notes also appear on the GitHub Releases page, one per tag.

## [0.6.8](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.7...v0.6.8) (2027-01-02)

### Bug Fixes

* **ansible:** check every host at once under --check ([bdb31f9](https://github.com/hyperi-io/hyperi-agent/commit/bdb31f969237b021624c6c4470e782e87616cbe3))
* ask why when coverage or a setting is lost ([cc9c302](https://github.com/hyperi-io/hyperi-agent/commit/cc9c30219885001dd578b630d5e8b19b15d696af))
* report TLS off in config when the running service has it ([fbb9817](https://github.com/hyperi-io/hyperi-agent/commit/fbb9817b3cd0f1e799d9736a6dc780826f0f461b))
* **security:** keep what no_log hides out of the Ansible role's errors ([07ad172](https://github.com/hyperi-io/hyperi-agent/commit/07ad1720b216364d485072efac05f3f6616ab8fe))
* **windows:** collect writes to a profile saved as Profile.ps1 ([d0a197a](https://github.com/hyperi-io/hyperi-agent/commit/d0a197a312891001a5834797e2f762dc773c2a63))
* **windows:** let a reinstall read what an uninstall left ([15f0bcf](https://github.com/hyperi-io/hyperi-agent/commit/15f0bcf2a0024807fc026d772141940aa7c55605))

## [0.6.7](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.6...v0.6.7) (2027-01-02)

### Bug Fixes

* **macos:** name new accounts and report administrator group changes ([2a872f2](https://github.com/hyperi-io/hyperi-agent/commit/2a872f2f93d88aea256174f924bd78bb17e81ad7))
* **macos:** read macOS's install history and more of its log ([4adc905](https://github.com/hyperi-io/hyperi-agent/commit/4adc905833faedadad5335770e552fed785393b0))
* **security:** mask secrets in auditd command lines ([492fe79](https://github.com/hyperi-io/hyperi-agent/commit/492fe794dda928289b79312c4ae6996c5cb89ac8))
* share one form for tests that set each rule off ([d432b79](https://github.com/hyperi-io/hyperi-agent/commit/d432b7947eea0e9fb52aa375d43401c3723606ca))
* update scalo and upload each release file in one piece ([91c3e18](https://github.com/hyperi-io/hyperi-agent/commit/91c3e1898a7d1b8ea2009a24129594a4d0d9125d))
* **windows:** collect reads and writes of watched files ([1c0c0f5](https://github.com/hyperi-io/hyperi-agent/commit/1c0c0f5b1873962b45dba42138855e87fc1fd38a))

## [0.6.6](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.5...v0.6.6) (2027-01-02)

### Bug Fixes

* add a launchd job in the Mac arrival test ([d4a71eb](https://github.com/hyperi-io/hyperi-agent/commit/d4a71eb34a7b09d7c84c58d2f95b63fb242306c9))
* align service names with endpoint integrations ([c6e97e4](https://github.com/hyperi-io/hyperi-agent/commit/c6e97e42e858875da2520ae32d88d33c68eb55e0))
* **ansible:** deploy to hosts that are in no group ([55b620a](https://github.com/hyperi-io/hyperi-agent/commit/55b620af2f908f71797bab1dd9f9b31dcd2d43fe))
* check that settings have one name in all four projects ([cc17cc3](https://github.com/hyperi-io/hyperi-agent/commit/cc17cc328d8a0e8ac65566cfa9a82f7f32a06ca6))
* check the settings in each integration's CI ([ce119f1](https://github.com/hyperi-io/hyperi-agent/commit/ce119f19118a5452978085d367a7564770b8f3af))
* clean up the host after an uninstall ([8d72703](https://github.com/hyperi-io/hyperi-agent/commit/8d72703895fbf233e268c8cb8e8836a9b7a594a9))
* close gaps in how the file reader resumes ([907797f](https://github.com/hyperi-io/hyperi-agent/commit/907797fd27d97b3e9a90e8a9efc344a324e80e69))
* deduplicate audit events and read more logs ([64def3e](https://github.com/hyperi-io/hyperi-agent/commit/64def3eee5138b96737269982572acd6055e8e8b))
* deploy the agent to a fleet with Ansible ([476f278](https://github.com/hyperi-io/hyperi-agent/commit/476f2784905a59cc9a62ab319cfc7fe0b00177d6))
* find the logs of twelve more Linux services ([da44875](https://github.com/hyperi-io/hyperi-agent/commit/da4487577f3c9c947791f211855f25b65abbcbfd))
* hold the shared checks to the event they name ([e0934cf](https://github.com/hyperi-io/hyperi-agent/commit/e0934cff3c1b7c78ca5f74f72fbb1c2cf70edef5))
* **macos:** read file changes from the endpoint integration ([c5a6ead](https://github.com/hyperi-io/hyperi-agent/commit/c5a6eadb951cb42c09a76c38490a31120b0c222a))
* name the third-party files in NOTICE ([1c86d55](https://github.com/hyperi-io/hyperi-agent/commit/1c86d55c7963106ab7495e17f4d9b989e228a49e))
* name what a Windows host doesn't log ([2269fac](https://github.com/hyperi-io/hyperi-agent/commit/2269fac9ad67f4130ee80ad69ebbcb86e36b6608))
* read package installs on a Mac without the integration ([dc9a08a](https://github.com/hyperi-io/hyperi-agent/commit/dc9a08a63d14669ec850203988b8459944166a8b))
* say which events a host's audit settings cost ([b1e5d40](https://github.com/hyperi-io/hyperi-agent/commit/b1e5d40a8dbeaafc60c3b29408a2bfe527325c8c))
* **security:** stop junction swaps affecting path lookup ([f6866b0](https://github.com/hyperi-io/hyperi-agent/commit/f6866b028f760ac96bd516891be7ac488c6bdfd7))
* **windows:** stop the disk buffer with the service ([8ecd54d](https://github.com/hyperi-io/hyperi-agent/commit/8ecd54d97b855551d66960ab53b4c9641c8dfb0b))

## [0.6.5](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.4...v0.6.5) (2026-12-31)

### Bug Fixes

* choose what a host collects by profiles ([d779ddf](https://github.com/hyperi-io/hyperi-agent/commit/d779ddf7c542f3d4c6e38f1a0228392759a31edb))
* correct the ATT&CK ids of 17 Linux audit keys ([319a50f](https://github.com/hyperi-io/hyperi-agent/commit/319a50f08a541bc300114ecbc3fba382467284d2))
* count the files that hold tokens once a day ([f07aca8](https://github.com/hyperi-io/hyperi-agent/commit/f07aca86161a959ecfc71800ee489c8858973b00))
* make container log discovery opt-in ([890cf36](https://github.com/hyperi-io/hyperi-agent/commit/890cf362796ad04c74a81496d7e0139db7a6854e))
* name the container on each audit record ([6968cbd](https://github.com/hyperi-io/hyperi-agent/commit/6968cbd49efec8db7594b9c7df6004a376e3e1cf))
* read Docker's events and container logs on Windows Server ([811d654](https://github.com/hyperi-io/hyperi-agent/commit/811d654c022b44013039dde7d84b676c46bf44f5))
* say which log has tokens in it ([7922e86](https://github.com/hyperi-io/hyperi-agent/commit/7922e869bfd7cbd009fee7fc584eb5512581fc95))

## [0.6.4](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.3...v0.6.4) (2026-12-30)

### Bug Fixes

* give Kani its stubbing option in Cargo.toml ([13b0cef](https://github.com/hyperi-io/hyperi-agent/commit/13b0cefc6490b9388c4c8b15c428f2d47aea4b31))
* keep the watchdog's ping on hosts with one CPU ([6bb52c6](https://github.com/hyperi-io/hyperi-agent/commit/6bb52c6aaccfbc327df7c764a1a96a193bb7429d))

## [0.6.3](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.2...v0.6.3) (2026-12-29)

### Bug Fixes

* keep each discovered log's name across restarts ([394f35e](https://github.com/hyperi-io/hyperi-agent/commit/394f35e63a25cb92e05121e0f927f90caa19e477))
* read the right logs as services come, go and change ([98b0b15](https://github.com/hyperi-io/hyperi-agent/commit/98b0b15361bed1db0b21a50bf67478282e323af7))

## [0.6.2](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.1...v0.6.2) (2026-12-29)

### Bug Fixes

* keep reading when service discovery fails ([fde7c35](https://github.com/hyperi-io/hyperi-agent/commit/fde7c351497aa5ea2937579dc27ba7c163ddf1be))
* read an Event Log channel first turned on after the agent starts ([03eaf19](https://github.com/hyperi-io/hyperi-agent/commit/03eaf193088ecd6f94795f77b8abe6636abd0e1c))
* read ForwardedEvents in the Windows default ([2e1ade2](https://github.com/hyperi-io/hyperi-agent/commit/2e1ade252c65a8e9ade82100bddf00982d7ff5d8))
* read on when an Event Log channel leaves and comes back ([eb7ae7f](https://github.com/hyperi-io/hyperi-agent/commit/eb7ae7f8a0e55845dcafc2518051dc43523eec93))
* warn when a service's config can't be read ([4de3361](https://github.com/hyperi-io/hyperi-agent/commit/4de336143ad2ec962810f545036c7635a626751b))

## [0.6.1](https://github.com/hyperi-io/hyperi-agent/compare/v0.6.0...v0.6.1) (2026-12-29)

### Bug Fixes

* keep first-run lines and test a new route before rejecting ([6f210d4](https://github.com/hyperi-io/hyperi-agent/commit/6f210d44bb874ccf68d0a5c6183b816bb5f027d7))

## [0.6.0](https://github.com/hyperi-io/hyperi-agent/compare/v0.5.2...v0.6.0) (2026-12-29)

### Features

* send host and service metrics ([5185548](https://github.com/hyperi-io/hyperi-agent/commit/5185548e81c642fdd56229cafc18d6dc4d883afb))
* send over one-way UDP and use OTLP in routes ([69b83ab](https://github.com/hyperi-io/hyperi-agent/commit/69b83abc3a10c211d821c4ea6d98627578b09a4f))

### Bug Fixes

* check PostgreSQL TLS against its startup settings ([87e7e3d](https://github.com/hyperi-io/hyperi-agent/commit/87e7e3d2fd3716f0cb9e88d13ac1ba061657bc22))
* leave out two more routine messages from macOS's privacy service ([198b4d4](https://github.com/hyperi-io/hyperi-agent/commit/198b4d491ff1bbd0342a5f45b1b3c7cc4016998c))

## [0.5.2](https://github.com/hyperi-io/hyperi-agent/compare/v0.5.1...v0.5.2) (2026-12-28)

### Bug Fixes

* drop Windows firewall service app blocks ([a5509f1](https://github.com/hyperi-io/hyperi-agent/commit/a5509f198169ae0d417ec04b97e495d0df325a55))

## [0.5.1](https://github.com/hyperi-io/hyperi-agent/compare/v0.5.0...v0.5.1) (2026-12-28)

### Bug Fixes

* check integration copy workflow against its pin ([3627953](https://github.com/hyperi-io/hyperi-agent/commit/36279530ca73040b463c3ab7e7034e3b1c08f8a5))
* leave out trustd's routine lines on macOS ([2b30803](https://github.com/hyperi-io/hyperi-agent/commit/2b308034ef4b2d596a14f8698938dbf6884c7a70))
* trust more than one extra CA on an OTLP sink ([db06e24](https://github.com/hyperi-io/hyperi-agent/commit/db06e245a3952cd9b79aff7243867aa349c8892e))

## [0.5.0](https://github.com/hyperi-io/hyperi-agent/compare/v0.4.2...v0.5.0) (2026-12-27)

### Features

* label events with ATT&CK techniques ([f1f5284](https://github.com/hyperi-io/hyperi-agent/commit/f1f5284b3c73fc2178f4d9d8b785a8db39b2e8c5))

### Bug Fixes

* collect WMI event consumers and keep drops on a failed query ([dac52df](https://github.com/hyperi-io/hyperi-agent/commit/dac52dfea5d238c69589b5554e60bc45b66ee284))
* enforce compliance summary counts and names ([26e61b0](https://github.com/hyperi-io/hyperi-agent/commit/26e61b01a738455e48f7c2b64d3e7d8d1f8ff20e))
* read discovered services' journals once and keep their log masks ([90a4169](https://github.com/hyperi-io/hyperi-agent/commit/90a4169b2d54fb97d1ec7c98458e2e779a087bcb))

## [0.4.2](https://github.com/hyperi-io/hyperi-agent/compare/v0.4.1...v0.4.2) (2026-12-27)

### Bug Fixes

* tag each record with its product and kind of log ([1e2d169](https://github.com/hyperi-io/hyperi-agent/commit/1e2d1695b82ea8462c523b82addd6ec80fac989f))

## [0.4.1](https://github.com/hyperi-io/hyperi-agent/compare/v0.4.0...v0.4.1) (2026-12-27)

### Bug Fixes

* check TLS against server settings ([6b16eb6](https://github.com/hyperi-io/hyperi-agent/commit/6b16eb679d213f22ae22afd93cd4037a6e8bde53))

## [0.4.0](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.13...v0.4.0) (2026-12-27)

### Features

* check a host's TLS settings against a profile ([c681b0e](https://github.com/hyperi-io/hyperi-agent/commit/c681b0e26e05d91a3c40cebe230f3ee9b06999c7))

### Bug Fixes

* find more service logs and finish renamed files ([eabc53e](https://github.com/hyperi-io/hyperi-agent/commit/eabc53e28e7201dbb83924b4918551912da1e824))

## [0.3.13](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.12...v0.3.13) (2026-12-27)

### Bug Fixes

* add the ATT&CK data file and its update job ([a0c754f](https://github.com/hyperi-io/hyperi-agent/commit/a0c754f052dc25871a7b71563f4939960c9ddf20))
* check each bench arm's whole output once in CI ([3dcdeec](https://github.com/hyperi-io/hyperi-agent/commit/3dcdeecf79527e0746195b475a7ca480382a82dd))
* **ci:** attach release files from the run that built them ([468806e](https://github.com/hyperi-io/hyperi-agent/commit/468806ec0cadaf43310040b1f190fd9c4f1a3812))
* **ci:** give a fork's pull request a runner ([565d9cf](https://github.com/hyperi-io/hyperi-agent/commit/565d9cf2e836d5ad9b7bfbf1628021767aeb24c8))
* correct settings handling and warn on risky settings ([bdced53](https://github.com/hyperi-io/hyperi-agent/commit/bdced53223d50aba2950aee68e3967151a0bb21b))
* fuzz the journal, unified log and audit spool parsers ([db634d0](https://github.com/hyperi-io/hyperi-agent/commit/db634d05f26b5e6f13e01067e6224972eed137f8))
* give each Windows event its own task and opcode text ([daddf96](https://github.com/hyperi-io/hyperi-agent/commit/daddf96d142ef2f42e76bc18d4a0a408a81141ea))
* keep file positions through read errors and wait out a crash ([b85b273](https://github.com/hyperi-io/hyperi-agent/commit/b85b273c455eb5ccd3584ab32631e9524d21f4fb))
* make tests fail when the rule they name is broken ([451a68a](https://github.com/hyperi-io/hyperi-agent/commit/451a68aadefc7753eb34a640ccc79ce226f8e2fb))
* move to grippo 0.5.11 and keep log positions ([695ed3d](https://github.com/hyperi-io/hyperi-agent/commit/695ed3dd5e0f3e691b67a7bdf221f359231140a2))
* publish the Windows installer and update feed ([17cd6dc](https://github.com/hyperi-io/hyperi-agent/commit/17cd6dca98451b8b4807ee574efa0e91ddfce55a))
* read a file refilled to the same length ([31cf38b](https://github.com/hyperi-io/hyperi-agent/commit/31cf38b92fe479f462c29e23b68ba8441d6dcf79))
* read IIS logs on request and stop losing data ([11bcd8a](https://github.com/hyperi-io/hyperi-agent/commit/11bcd8aa24c2ac838a39acfda3d10a2918f84860))
* read journal logins when auth.log is a link ([0addb6b](https://github.com/hyperi-io/hyperi-agent/commit/0addb6b9ebb2f23429fb68ce78580e08539edead))
* read lines a late or copied log file still holds ([c7784e0](https://github.com/hyperi-io/hyperi-agent/commit/c7784e01d35c767b7aeb940330d16641710bf81f))
* read macOS unified logs after a boot ([1b5709a](https://github.com/hyperi-io/hyperi-agent/commit/1b5709a039d48251505f258bfc6a3bce005e5c42))
* read the logs a service's start command names ([97e2032](https://github.com/hyperi-io/hyperi-agent/commit/97e2032131da0d5689bbf13efbb12c90675a9a02))
* report macOS audit records the spool cap deleted ([2cf6556](https://github.com/hyperi-io/hyperi-agent/commit/2cf6556d106cefe0b111201edd06f37f9af32212))
* restart sources separately and read auth logs from journal ([97ec7dd](https://github.com/hyperi-io/hyperi-agent/commit/97ec7dd87c4943d35d6fa3e06e228d0d1360039d))
* **security:** reject a second key in the served repo key ([c3072dd](https://github.com/hyperi-io/hyperi-agent/commit/c3072dd1ca9b3340207ec78261d359e16288aeb2))
* watch every sink certificate's expiry each day ([29b8603](https://github.com/hyperi-io/hyperi-agent/commit/29b8603ca357d84ae577c4e1828e70071d51e311))
* **windows:** wait for the agent's exe before replacing it ([f411ece](https://github.com/hyperi-io/hyperi-agent/commit/f411ece3463a6b0dd9ea91449cedb7940f1b287f))
* **windows:** write an event again when Windows rejects it ([4441c26](https://github.com/hyperi-io/hyperi-agent/commit/4441c262aade63317cbf4f8109a338587d11b3ef))

## [0.3.12](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.11...v0.3.12) (2026-12-25)

### Bug Fixes

* read more services in full and lose fewer logs when storage fails ([e51e43c](https://github.com/hyperi-io/hyperi-agent/commit/e51e43c1cb182401e54050060c09000dcbcab671))
* **security:** fix log loss, install rights and secrets in errors ([54fc1d7](https://github.com/hyperi-io/hyperi-agent/commit/54fc1d7214b78b0c1def050d6a5fb72b3b980113))
* **security:** fix Windows rollback, repair and token gaps ([af9033c](https://github.com/hyperi-io/hyperi-agent/commit/af9033c93d7cd7dbb3b8af71afcead3d032e34b7))
* start a restarted source from the cursor on disk ([8207237](https://github.com/hyperi-io/hyperi-agent/commit/8207237b3305065ce31904fc8dddbccc57bdb2d0))
* start the agent's own metric names with agent_ ([84e4020](https://github.com/hyperi-io/hyperi-agent/commit/84e4020d4ee2bd99d4d2d9e6bbba321583d4fb84))
* warn on an unknown log level and name masked credentials ([751e077](https://github.com/hyperi-io/hyperi-agent/commit/751e077cd7591543b9010371cdb77c27a6d98eaf))
* watch a Windows update installed just after a crash ([7417084](https://github.com/hyperi-io/hyperi-agent/commit/7417084cde49af13d9abdffc2f62dec1189cf940))

## [0.3.11](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.10...v0.3.11) (2026-12-24)

### Bug Fixes

* **security:** mask nested passwords in JSON text ([fa09a2a](https://github.com/hyperi-io/hyperi-agent/commit/fa09a2a9af6c0b2b10f0061256b12fd5254a39fa))
* **security:** mask passwords in nested quotes ([dff3f90](https://github.com/hyperi-io/hyperi-agent/commit/dff3f901e20ea7838c8f17524d21f86ab72436ef))

## [0.3.10](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.9...v0.3.10) (2026-12-23)

### Bug Fixes

* **security:** check Linux tarballs against SHA-384 ([8bf40c3](https://github.com/hyperi-io/hyperi-agent/commit/8bf40c32b9bb642cb62243def49d713bbd87f2b8))
* update scalo and put mimalloc behind a feature ([914016a](https://github.com/hyperi-io/hyperi-agent/commit/914016a10d5910eacc7a9517b4b08fc1db79c671))
* **windows:** stop a silent MSI install restarting Windows ([4bcec00](https://github.com/hyperi-io/hyperi-agent/commit/4bcec00ef8762f8b208246e2aa84f100d73c89eb))

## [0.3.9](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.8...v0.3.9) (2026-12-23)

### Bug Fixes

* **deps:** update scalo to 2.14.85 ([dc79225](https://github.com/hyperi-io/hyperi-agent/commit/dc79225025d7447e5968bda6e0f0e62cd7741e96))
* end quietly when the output reader stops early ([09150ab](https://github.com/hyperi-io/hyperi-agent/commit/09150ab7cfecd4482a12f62dccfa7ef3d478fe7d))
* read a log made while the agent was down from its first line ([2a50d50](https://github.com/hyperi-io/hyperi-agent/commit/2a50d500d1a19c0f6ef6781ab9d91054fcad96e9))
* **security:** sign the update feed and macOS checksums over SHA-384 ([713d5e8](https://github.com/hyperi-io/hyperi-agent/commit/713d5e846fa005786447503dda40659b89598fcb))
* store a first listing's file positions together ([be121e4](https://github.com/hyperi-io/hyperi-agent/commit/be121e4656a7c0e44c00ce05061245500d052b86))
* **windows:** let go of a log file another program opens ([6e1c388](https://github.com/hyperi-io/hyperi-agent/commit/6e1c388348e04b0378e8fc86e69153006a48ab1a)), closes [#229](https://github.com/hyperi-io/hyperi-agent/issues/229)

## [0.3.8](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.7...v0.3.8) (2026-12-22)

### Bug Fixes

* clear the CodeQL pointer and test logging alerts ([74aef71](https://github.com/hyperi-io/hyperi-agent/commit/74aef71ef8c4b1398b9b14edface8c7a6e9db620))
* **deps:** lock grippo 0.5.3 ([b70b2d7](https://github.com/hyperi-io/hyperi-agent/commit/b70b2d7a2e245e4825d0aa3281b9b7f3054a155e))
* **deps:** lock grippo 0.5.4 ([a0da0a2](https://github.com/hyperi-io/hyperi-agent/commit/a0da0a278498f8e620a9d71f571ac9f1ad0cfde8))
* **deps:** update grippo to 0.5.10 ([ed4bd47](https://github.com/hyperi-io/hyperi-agent/commit/ed4bd4778cb48986df60810e344e2fd27df962a2))
* **deps:** update rust-dependencies ([#224](https://github.com/hyperi-io/hyperi-agent/issues/224)) ([cce8457](https://github.com/hyperi-io/hyperi-agent/commit/cce84574afd540672fce63cf5f66a11bfd46ceb2))
* **deps:** update signpath/github-action-submit-signing-request action to v3.2 ([#225](https://github.com/hyperi-io/hyperi-agent/issues/225)) ([c9de138](https://github.com/hyperi-io/hyperi-agent/commit/c9de138cc9693348e149ec15f04b3d8d4dcd687d))
* **installer:** run install.sh from main on its last line ([a434657](https://github.com/hyperi-io/hyperi-agent/commit/a434657c85be9859d22e2bed929f2fe18025f8ea))
* **pipeline:** store cursors for a batch sent at stop ([3f32900](https://github.com/hyperi-io/hyperi-agent/commit/3f329006bd490d9aedc29c5374aff24cd5517f32))
* release hyperi-agent on the GA channel ([fd574a0](https://github.com/hyperi-io/hyperi-agent/commit/fd574a09a6169609ee3a07ef37bdb1e156bf8e8d))
* **release:** attach macOS assets for Apple silicon only ([0fb4548](https://github.com/hyperi-io/hyperi-agent/commit/0fb45481b8ba13915d6f5045b0e9f999c345af5a))
* run the commit-msg fallback on Python 3.15 ([bf5d69a](https://github.com/hyperi-io/hyperi-agent/commit/bf5d69aaa07f31eb05d10101cd6fea20c504b888))
* **test:** hold the CRI run until its cutting piece arrives ([a547550](https://github.com/hyperi-io/hyperi-agent/commit/a547550a4c3e1916433608b9aa15b6360bb736ec))
* verify update feeds over SHA-384 and test against scalo TLS rules ([96d1a1a](https://github.com/hyperi-io/hyperi-agent/commit/96d1a1a7604cc362242579a3202ad3263759bd4b))

## [0.3.7](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.6...v0.3.7) (2026-12-17)

### Bug Fixes

* **ci:** build the aarch64 binary on the org's arm64 runner ([2924ab4](https://github.com/hyperi-io/hyperi-agent/commit/2924ab437ef600a9845ec4d436d92f812bb751d5))
* **ci:** clear the quality warnings on main ([c780096](https://github.com/hyperi-io/hyperi-agent/commit/c78009677e518c187a58cf2e102a190741339664))
* **ci:** clear zizmor findings in the workflows ([b94f0dc](https://github.com/hyperi-io/hyperi-agent/commit/b94f0dca371bd460bd4405a468a1830fc9522c5a))
* **ci:** fix Linux package test permissions on ARC ([e874111](https://github.com/hyperi-io/hyperi-agent/commit/e874111c18ba74215388ed8016fc37ad87a14093))
* **ci:** give the MSI install step 25 minutes ([65597d7](https://github.com/hyperi-io/hyperi-agent/commit/65597d7051ec7dfbfb0690c60f3e496668babe97))
* **ci:** install NASM for the Windows FIPS build ([282110d](https://github.com/hyperi-io/hyperi-agent/commit/282110d98a1203835b68d5ac16820e422c8ccf11))
* **ci:** pick runners from the org runner map ([301df94](https://github.com/hyperi-io/hyperi-agent/commit/301df94eea887d4301021aad903a726071d45057))
* **ci:** run feed jobs on org runners for the private repo ([cac6d1a](https://github.com/hyperi-io/hyperi-agent/commit/cac6d1a17bcf48496976ec123a55237afb21821d))
* **ci:** run linux-repo on the arc-public-4x8 runners ([499f806](https://github.com/hyperi-io/hyperi-agent/commit/499f80635d62bae4f3f96290c4eabcc1ee7e8f74))
* **ci:** run the MSI job on the nscloud Windows runner ([192de2f](https://github.com/hyperi-io/hyperi-agent/commit/192de2f871f0057de21ccf1eb2686a8e742874cc))
* **config:** load the checked config and identity bytes ([d600d09](https://github.com/hyperi-io/hyperi-agent/commit/d600d09eae72805124ab31b79a2fdef49870a4f4))
* correct log discovery, rescans and collection ([e454d6b](https://github.com/hyperi-io/hyperi-agent/commit/e454d6b27656105241c9647b0e438ad5b7977513)), closes [#152](https://github.com/hyperi-io/hyperi-agent/issues/152)
* cut per-record allocations on Rust 1.100 ([9858f71](https://github.com/hyperi-io/hyperi-agent/commit/9858f71e1c6e8a1d946d913329bfb1644c80a5c1))
* **deps:** lock grippo 0.4.5 ([8a9f17d](https://github.com/hyperi-io/hyperi-agent/commit/8a9f17d92cf3f1cfb3f168580a496e33052d6769))
* **deps:** lock scalo 2.14.75 ([b117f43](https://github.com/hyperi-io/hyperi-agent/commit/b117f43053bb75e149369e35c8ce3d321b531437))
* **deps:** lock scalo 2.14.79 and grippo 0.4.3 ([c9e920b](https://github.com/hyperi-io/hyperi-agent/commit/c9e920ba6d9addfeb330d8ad922c8d00a9371aab))
* **deps:** move serde_json to 1.0.157 for two advisories ([2a93fef](https://github.com/hyperi-io/hyperi-agent/commit/2a93fef83009270ea602ed10bd979a46af1fd922))
* **deps:** move to grippo 0.5.1 and scalo 2.14.81 ([4ce2020](https://github.com/hyperi-io/hyperi-agent/commit/4ce2020b668dced46c55bd498b25d147bd884b20))
* **filter:** keep Windows credential masks when scrub is off ([3ba8f3d](https://github.com/hyperi-io/hyperi-agent/commit/3ba8f3da7442340a6f918a952840eac9050ee2c8))
* **installer:** remove group and world write access from config ([fa3e9ab](https://github.com/hyperi-io/hyperi-agent/commit/fa3e9abfa2a15792c30090af7d6d5034c67d9e21))
* **macos:** build and ship Apple silicon only ([79b6bad](https://github.com/hyperi-io/hyperi-agent/commit/79b6bad1f8f12d10f36aa43b422bfde7ae4a380a))
* **scrub:** mask -Password values via grippo 0.4.6 ([772ebdc](https://github.com/hyperi-io/hyperi-agent/commit/772ebdcca13f815eac18b8ee16ec88b3a47212e8))
* **scrub:** mask net use and net user passwords in every record ([12d8168](https://github.com/hyperi-io/hyperi-agent/commit/12d81684c42014aa02af2643d60684a2586aaba3))
* **scrub:** mask parameter bindings with grippo 0.4.7 ([1c9e2e4](https://github.com/hyperi-io/hyperi-agent/commit/1c9e2e49ecdeb4ac73ccfb266313891c5e67d6b7)), closes [grippo-rs#168](https://github.com/hyperi-io/grippo-rs/issues/168)
* use scalo 2.14.74 with grippo 0.4.0 and cnsa2 TLS profiles ([7b4a507](https://github.com/hyperi-io/hyperi-agent/commit/7b4a507076a7dde7441e808744927921ad8e53c9))

## [0.3.6](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.5...v0.3.6) (2026-12-04)

### Bug Fixes

* **file:** read legacy code-page log files ([d93603f](https://github.com/hyperi-io/hyperi-agent/commit/d93603fc4ab4439e1273f2fc304ba90debe3f29b))

## [0.3.5](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.4...v0.3.5) (2026-12-04)

### Bug Fixes

* keep the agent alive on SIGHUP at startup ([f8e3630](https://github.com/hyperi-io/hyperi-agent/commit/f8e3630602ad64c28ae5d6c5ba4464654586caad))
* wait for the log writer before dropping stderr ([d03b0e2](https://github.com/hyperi-io/hyperi-agent/commit/d03b0e2b38d431d329ba109ed27e6be110abf1bd))

## [0.3.4](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.3...v0.3.4) (2026-12-04)

### Bug Fixes

* **core:** correct non-ASCII text parsing and Windows credential masking ([c68bf07](https://github.com/hyperi-io/hyperi-agent/commit/c68bf0763f2a402b39b0a5e648bbd039bb2c917e))
* **core:** join quoted CSV newlines and stop CRI runs at bad lines ([6ef5564](https://github.com/hyperi-io/hyperi-agent/commit/6ef5564e56c14a67debda44acc136d190204c256))
* **core:** keep systemd unit names out of the email scrub ([d32b978](https://github.com/hyperi-io/hyperi-agent/commit/d32b9789991fe3936dd646563a1e2eaa4f076964))
* **core:** make the strong TLS profile TLS 1.3 only by default ([d400888](https://github.com/hyperi-io/hyperi-agent/commit/d4008886c347a51c312692f985ccf5f6679d9a8c))
* **core:** send the unfinished batch when the agent stops ([d1fa410](https://github.com/hyperi-io/hyperi-agent/commit/d1fa4102f104a0c2cdcfce083b003cb875df17c8))
* **core:** send what the sources queued when the agent stops ([05448f4](https://github.com/hyperi-io/hyperi-agent/commit/05448f4d25982bbc7e5fc8292a712ffb925909be))
* **core:** use grippo 0.2 via scalo 2.14.57 ([b7587b7](https://github.com/hyperi-io/hyperi-agent/commit/b7587b72add2c1e277aa894051c01f0f01a32c4a))
* **core:** use scalo profiles for route proof and DoH, check repo keys ([7386246](https://github.com/hyperi-io/hyperi-agent/commit/7386246d072466019199d36e54b1539dd76f4fb7))
* **macos:** report missing edge-integration-macos in validate --explain ([0ddebea](https://github.com/hyperi-io/hyperi-agent/commit/0ddebeae627c95245d89f3d81d1806670f92cd95))
* take scalo 2.14.68, its TLS profiles and grippo 0.3.1 ([ff2f13a](https://github.com/hyperi-io/hyperi-agent/commit/ff2f13ab037d337b25dbf3f6efdea0a83a6f48a9))
* **windows:** name groups and rights in config errors ([1c6ae1a](https://github.com/hyperi-io/hyperi-agent/commit/1c6ae1a084ff043b85fe68a69b6280dfe9cc7e8b))

## [0.3.3](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.2...v0.3.3) (2026-12-01)

### Bug Fixes

* **core:** scrub secrets and PII from records ([57e72f5](https://github.com/hyperi-io/hyperi-agent/commit/57e72f519592bfc5fa2e0885bcbf7166ae213cce))
* **macos:** collect the audit spool or unified log ([e2fa45b](https://github.com/hyperi-io/hyperi-agent/commit/e2fa45bb52bd6c97f15d2868fe3033be0c3b3e99))
* **macos:** prevent spool and unified log record loss ([a51e6cb](https://github.com/hyperi-io/hyperi-agent/commit/a51e6cb44841a7361e25b78054420fd6436bf1b0))
* **test:** wait for a denied channel ACL to take effect ([38ee499](https://github.com/hyperi-io/hyperi-agent/commit/38ee4993f1d8f054d2978455c5fd522dd22bf1aa))

## [0.3.2](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.1...v0.3.2) (2026-11-29)

### Bug Fixes

* **core:** count host sleep in the clock-step check ([fcfedc3](https://github.com/hyperi-io/hyperi-agent/commit/fcfedc3adc7f8da6f6c5658ccd1295929a4b0305))
* **core:** store spooled cursors when the spool is full ([b27dfcf](https://github.com/hyperi-io/hyperi-agent/commit/b27dfcfdb4d28d88b70c8a434e828a543da7053d))
* **installer:** test upgrade rollback with config intact ([104b731](https://github.com/hyperi-io/hyperi-agent/commit/104b731ffa1cf85b897ab6486b86fc0e5a887125))
* **linux:** collect the audit, system and package logs by default ([b594a22](https://github.com/hyperi-io/hyperi-agent/commit/b594a2260ea8cb3784fff91e1917be94ed59dae4))
* **release:** attach installers to GitHub releases ([87e6850](https://github.com/hyperi-io/hyperi-agent/commit/87e6850fd834ce1cfd50c58dc5709ff819355e9d))
* **test:** extend delivery test waits for slow hosted disks ([4338152](https://github.com/hyperi-io/hyperi-agent/commit/4338152337ea6cd50bc6a84a87219a8438767471))
* **windows:** give hyperi-agent.exe a version resource ([9889882](https://github.com/hyperi-io/hyperi-agent/commit/9889882b977a4065bf8f1084bea55ef89a45b049))
* **windows:** sync Event Log selection with edge-integration-windows ([b565914](https://github.com/hyperi-io/hyperi-agent/commit/b5659145a64ae66edd449e72262968dc3e7006eb))

## [0.3.1](https://github.com/hyperi-io/hyperi-agent/compare/v0.3.0...v0.3.1) (2026-11-28)

### What's Changed
* docs(install): say a notarised macOS pkg needs a support agreement by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/119
* docs: link CEL to its overview and language definition by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/122
* ci: add remote Windows code checks by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/121
* docs(collection): document host metric exclusions on container hosts by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/125
* test(macos): check managed preferences in the install test by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/126
* fix(deps): update to scalo 2.14.40 by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/127
* fix(core): send http and syslog through scalo by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/128
* fix(core): default every sink to the strong TLS profile by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/129
* fix(core): prevent duplicate reads after Windows file replacement by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/131
* fix(scripts): give the Windows check fresh file times by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/133
* fix(core): resume a file after its st_dev changes by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/132
* fix(core): use the OS verifier for gRPC receivers by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/130
* fix(core): set up scalo's cascade before the signal handler by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/134
* fix(deps): update to scalo 2.14.46 by @catinspace-au in https://github.com/hyperi-io/hyperi-agent/pull/135

## [0.3.0](https://github.com/hyperi-io/hyperi-agent/compare/v0.2.0...v0.3.0) (2026-11-26)

### Features

* **core:** send host and agent metrics over OTLP ([f207dce](https://github.com/hyperi-io/hyperi-agent/commit/f207dcede17d4fc99304cab60beecaa63ae05132))

### Bug Fixes

* **catalogue:** find container and audit logs ([7607abb](https://github.com/hyperi-io/hyperi-agent/commit/7607abb19109c6493128ae780b97fcc5879d1031))
* **catalogue:** find nginx and Apache logs on openSUSE ([6aea9bc](https://github.com/hyperi-io/hyperi-agent/commit/6aea9bc641a6ece2f5c98d212499d2fd77102d35))
* **catalogue:** read the Windows DNS Server debug log with profiles ([60390fe](https://github.com/hyperi-io/hyperi-agent/commit/60390fe0afc5dde8d589373ad27f58ebe3ea3741))
* **catalogue:** trim targeted DNS profile records ([1fc8119](https://github.com/hyperi-io/hyperi-agent/commit/1fc8119df7c6d50276010ca80549939c725ea30e))
* check failed route TLS proofs with DoH ([63f0930](https://github.com/hyperi-io/hyperi-agent/commit/63f09302d08a5c9c38678f1e431df8d7c31d71eb))
* **ci:** log systemd state on package test failure ([538306b](https://github.com/hyperi-io/hyperi-agent/commit/538306bdacfdb3331ef44ed36e9341d54e6702e5))
* **ci:** retry the protoc install on Windows ([d3812f4](https://github.com/hyperi-io/hyperi-agent/commit/d3812f48d22206feac409418a4192174f9a58d34))
* **ci:** sign release MSIs when SignPath is configured ([07d5b07](https://github.com/hyperi-io/hyperi-agent/commit/07d5b07907024d6810094bc058460db2165080cc))
* **ci:** use Azure mirror in Ubuntu package tests ([b509556](https://github.com/hyperi-io/hyperi-agent/commit/b5095566b3253ecd6495cafe13f8a58e49b0467c)), closes [#52](https://github.com/hyperi-io/hyperi-agent/issues/52)
* **cli:** quiet validate and services stderr ([810acc8](https://github.com/hyperi-io/hyperi-agent/commit/810acc8d53b64172a835b2430dd31019663875a6))
* **config:** apply policy in scalo and fix explain ([8bec80c](https://github.com/hyperi-io/hyperi-agent/commit/8bec80cb1533df4700a5a5dcd2c6cf988805f71f))
* **config:** read Group Policy and macOS managed preferences ([17433c2](https://github.com/hyperi-io/hyperi-agent/commit/17433c2cd252892bbcdf4ecf1acc5b59324f4579))
* **config:** start from policy when agent.yaml is missing ([21b4681](https://github.com/hyperi-io/hyperi-agent/commit/21b468145c2396b2b25fa52f9a1d111f41e816c8))
* **core:** add a live tap with access checks ([3e456b5](https://github.com/hyperi-io/hyperi-agent/commit/3e456b5e4172ec42cd39daf43c43f7effb5241fb))
* **core:** add an opt-in memory limit ([057d22d](https://github.com/hyperi-io/hyperi-agent/commit/057d22d86ded3c3b28977d780c21ba06d9e620e3))
* **core:** add an OTLP sink for logs ([a0beaf2](https://github.com/hyperi-io/hyperi-agent/commit/a0beaf26e45cb5a268f85e9ffe38d4b1add16b24))
* **core:** adjust the collection level by event rate ([1ba2524](https://github.com/hyperi-io/hyperi-agent/commit/1ba2524dbd8a13fc11d2157ffcbb50d6843fd5e8))
* **core:** cap a receiver's Retry-After at an hour ([44b042a](https://github.com/hyperi-io/hyperi-agent/commit/44b042a5fef558c381db1d948aa3374752cbb44b))
* **core:** check log file ownership for trusted configs ([af85d68](https://github.com/hyperi-io/hyperi-agent/commit/af85d68653731a70ef8c5f5158578c9ed18cf239))
* **core:** close files that go quiet ([c86b715](https://github.com/hyperi-io/hyperi-agent/commit/c86b71530ff556f34d90faaf0bbfc1fac6c8c17b))
* **core:** count reads and errors per source ([#59](https://github.com/hyperi-io/hyperi-agent/issues/59)) ([a5c0a69](https://github.com/hyperi-io/hyperi-agent/commit/a5c0a69b6823fa9cfcb12896089fd27c59d48e76))
* **core:** cut repeat file open warnings ([8ac490c](https://github.com/hyperi-io/hyperi-agent/commit/8ac490c02f8604f4b2bc3e35ecb04fbb397e1689))
* **core:** detect rewrites with unchanged headers ([b2255a5](https://github.com/hyperi-io/hyperi-agent/commit/b2255a56339e6dfbda439af7061410ae3cc464a7))
* **core:** drop records matching CEL rules at sources and before the sink ([45f2bad](https://github.com/hyperi-io/hyperi-agent/commit/45f2bad74e7514f62775ffbc9841b2b4e7a60f66))
* **core:** expect darwin as the OTLP os.type on macOS ([cdce11a](https://github.com/hyperi-io/hyperi-agent/commit/cdce11a2de16969e7406b6e2fc495943538c4639))
* **core:** fix config loading, cursor recovery and delivery ([f3d8d8c](https://github.com/hyperi-io/hyperi-agent/commit/f3d8d8c8d5a315c0aa8b5509b25e63de6f9949b5))
* **core:** hash the install id into record ids ([14397a8](https://github.com/hyperi-io/hyperi-agent/commit/14397a84b55b1177d8113214c2d2a8361e4c2f56))
* **core:** keep a parser panic to its record ([4ce1df1](https://github.com/hyperi-io/hyperi-agent/commit/4ce1df15c979a781b987edeb67006c3be1c6efeb))
* **core:** keep quiet files open when unread data is appended ([e07fc3a](https://github.com/hyperi-io/hyperi-agent/commit/e07fc3a8c4d862b8bcc12fe169c92e7b946b0a48))
* **core:** keep routed sink state and resume discovered sources ([635d440](https://github.com/hyperi-io/hyperi-agent/commit/635d440d789773abf4d213f763d8b94bcb683619))
* **core:** limit hex cursors to ASCII hex digits and keep ${} ([e29e31f](https://github.com/hyperi-io/hyperi-agent/commit/e29e31f538fa3eab2e68a247f0ab6df087c44efb))
* **core:** limit stop wait for blocking threads ([d115cbc](https://github.com/hyperi-io/hyperi-agent/commit/d115cbccadcd1111d34ca4ef9c124facad2210dd))
* **core:** log the first disk-full error ([845545a](https://github.com/hyperi-io/hyperi-agent/commit/845545abcf9b0fb02b36fbf8bd4f5030c19f3fbf))
* **core:** mark each stored cursor with its format ([d103504](https://github.com/hyperi-io/hyperi-agent/commit/d103504ca4fa5cb86c0d6178b5087f2821c3519c))
* **core:** mask credentials in the event message ([125a87c](https://github.com/hyperi-io/hyperi-agent/commit/125a87c3d55fae301e2ef277635195c909346939))
* **core:** mask passwords in Windows command lines and script blocks ([3a2f91a](https://github.com/hyperi-io/hyperi-agent/commit/3a2f91a5897af771fdd4a76c6158749c7df131f1))
* **core:** queue batches on disk during sink outages ([763d1d9](https://github.com/hyperi-io/hyperi-agent/commit/763d1d92df2874d20e3b1276e3f33979c40e8fba))
* **core:** read Windows DNS Server debug logs ([c1891f3](https://github.com/hyperi-io/hyperi-agent/commit/c1891f36c770259f961029b7f2a1b2ebcca434e2))
* **core:** reload the config on SIGHUP ([fb4e6e8](https://github.com/hyperi-io/hyperi-agent/commit/fb4e6e861bc55ba01f7fd192f17922ae2a8c7057))
* **core:** report CPU time by mode and dropped packets ([0ac1d0e](https://github.com/hyperi-io/hyperi-agent/commit/0ac1d0e0ece520dd997c9b32dd66dc31f97c6fb9))
* **core:** report upstream loss and number records ([b77ddb8](https://github.com/hyperi-io/hyperi-agent/commit/b77ddb8e3285ea1159a867d81138862ffc2fc72e))
* **core:** send records on the first proven route ([aa377cc](https://github.com/hyperi-io/hyperi-agent/commit/aa377ccd389287608096ad933bf354b6a1568edd))
* **core:** share one sink writer in kill tests ([e4c08fd](https://github.com/hyperi-io/hyperi-agent/commit/e4c08fd5286f801138ce51fd4bce78d3491b555f))
* **core:** skip hard links and cap event rate ([92f89cd](https://github.com/hyperi-io/hyperi-agent/commit/92f89cdc2706f10c6378d7f34942e8db8bc8ed45))
* **core:** spread retry waits with jitter ([e2a781a](https://github.com/hyperi-io/hyperi-agent/commit/e2a781a9572b2bfe8070c8c80070a13cad230754))
* **core:** stop two file_tail tests racing ([e8d01b5](https://github.com/hyperi-io/hyperi-agent/commit/e8d01b58b8a39766cee56da9af146cc9784083ba))
* **core:** use mimalloc on Windows and the system allocator on macOS ([de1c558](https://github.com/hyperi-io/hyperi-agent/commit/de1c558ec08eae8fd991cd1a57c323458c8e8cfa))
* **core:** wait for the cursor in the pieces test ([8182863](https://github.com/hyperi-io/hyperi-agent/commit/818286390aa1e45d44934407195a4ff15b6c2f42))
* **core:** warn before the client cert expires ([f117163](https://github.com/hyperi-io/hyperi-agent/commit/f117163b80a404860dc12de74545d2d747d574bc))
* **deps:** require scalo 2.14.34 ([00139aa](https://github.com/hyperi-io/hyperi-agent/commit/00139aa2c3064315a699be854a8fa4a7f6ca8f45))
* **deps:** take scalo 2.14.35 ([fd9fa34](https://github.com/hyperi-io/hyperi-agent/commit/fd9fa3476682c318d7a0d091e45146746a675781))
* **deps:** take scalo 2.14.36 ([c611a65](https://github.com/hyperi-io/hyperi-agent/commit/c611a65744aa04437d66e984293d5dc150e73956))
* **deps:** take windows-registry 0.100 and regex 1.13 ([85404c4](https://github.com/hyperi-io/hyperi-agent/commit/85404c468384a77541c9c8d598bd8641bb0c86ea))
* drop unused overlays, document trust group ([1354c52](https://github.com/hyperi-io/hyperi-agent/commit/1354c52a5a9e564fc3013bf21aa74644c6767056))
* give each install an instance id ([5f9236b](https://github.com/hyperi-io/hyperi-agent/commit/5f9236bebbbd4d715314c569f93ad4d2ebbf2154))
* **installer:** generate a Jamf schema and example profile ([f48327e](https://github.com/hyperi-io/hyperi-agent/commit/f48327ec844d462de97dfb80e727cc9bbaef720d))
* **installer:** reject installs when disk space is low ([085d473](https://github.com/hyperi-io/hyperi-agent/commit/085d4735fa6c365f0eea4a2cb0f05683fa8b58d5)), closes [#57](https://github.com/hyperi-io/hyperi-agent/issues/57)
* **linux:** run the service at low priority ([0434050](https://github.com/hyperi-io/hyperi-agent/commit/043405062daf8422a351016dbd7e5e9d1d419706))
* **linux:** ship deb, rpm and apk packages ([418e290](https://github.com/hyperi-io/hyperi-agent/commit/418e29079f0ee62d75d46723cd2ddd78e6698bb1))
* **msi:** upgrade a running agent without error 1018 ([f95e4f5](https://github.com/hyperi-io/hyperi-agent/commit/f95e4f5583dcc8d17ef9ba6f7f19c8007d6886e1))
* **msi:** write agent.yaml from ENDPOINT ([dc60603](https://github.com/hyperi-io/hyperi-agent/commit/dc6060340c945003fb1019cb4f9df9b28df1d3e5))
* **packaging:** check tarball signatures and checksums in install.sh ([41d08bc](https://github.com/hyperi-io/hyperi-agent/commit/41d08bceb7425b961b58de5366c5e0b1be78688e))
* **packaging:** install on macOS as a LaunchDaemon ([7a503ae](https://github.com/hyperi-io/hyperi-agent/commit/7a503aec390711ec88206194c3299af5824e7b07))
* **packaging:** install the Linux agent from signed package repos ([2171168](https://github.com/hyperi-io/hyperi-agent/commit/2171168a860c1a84c08b29f5d701f2281240fea8)), closes [#951](https://github.com/hyperi-io/hyperi-agent/issues/951)
* **packaging:** macOS log rotation, SBOM and service status ([cd4e2b8](https://github.com/hyperi-io/hyperi-agent/commit/cd4e2b82044d689d8fcbd2233777b742e2c7ac61))
* **packaging:** restrict the systemd unit and add OpenRC reload ([4a851ba](https://github.com/hyperi-io/hyperi-agent/commit/4a851baec91937e385ac450014e5d39358ea9c1b))
* **release:** ship SBOMs and add a FIPS build ([5e1cae2](https://github.com/hyperi-io/hyperi-agent/commit/5e1cae218702d4326a64cf8adfd5f140a29e5640))
* start on the last good config ([f21bd8d](https://github.com/hyperi-io/hyperi-agent/commit/f21bd8d2f935fa4261cc0d83d75dc523323279fe))
* **test:** truncate soak logs and write the eventcreate marker earlier ([a492f36](https://github.com/hyperi-io/hyperi-agent/commit/a492f36ac66c4a84aa0c4ce1544543fc37c04287))
* **test:** wait for the reject-file failure log ([c3a65bf](https://github.com/hyperi-io/hyperi-agent/commit/c3a65bf026882cad8c8232a780a8e532c8bc42c7))
* **update:** stage and hold releases, roll back on failure ([fc89d1b](https://github.com/hyperi-io/hyperi-agent/commit/fc89d1b9064078b50bf9791b0c7a8bcfd3c8970c))
* **windows:** add Group Policy templates ([316530f](https://github.com/hyperi-io/hyperi-agent/commit/316530f5b8e6fc696165df953bed0cf67bd7c7b1))
* **windows:** check link owners and opened paths in the file tail ([6c9f1a6](https://github.com/hyperi-io/hyperi-agent/commit/6c9f1a67eaf0246a67896b3fcb009f9241ef2200))
* **windows:** check query lists, links and service event times ([416684e](https://github.com/hyperi-io/hyperi-agent/commit/416684e7dc66ab00f6e2365f2e8fa35c6bb0b387))
* **windows:** detect four more host roles ([e3bd601](https://github.com/hyperi-io/hyperi-agent/commit/e3bd601a73c8fb1637e5ef4f9ae728e40fd9ba3b))
* **windows:** halve batches when events don't fit ([c5fddcc](https://github.com/hyperi-io/hyperi-agent/commit/c5fddcc507dec898442ba7ccf157c6ca76d13419))
* **windows:** keep the old agent when an MSI upgrade fails ([acbc6dc](https://github.com/hyperi-io/hyperi-agent/commit/acbc6dc5ebbda9ab24e72d427fc038357d7dc1cf))
* **windows:** log agent events in Event Viewer ([2603cb1](https://github.com/hyperi-io/hyperi-agent/commit/2603cb10897bb092eaf237e04eb06bc16b9db1a0))
* **windows:** match the ACL test to the trust check ([853c9f8](https://github.com/hyperi-io/hyperi-agent/commit/853c9f8337f54be9037a3ae0ec529fc329eb4ad7))
* **windows:** pick Event Log queries by level and role ([00e0b0b](https://github.com/hyperi-io/hyperi-agent/commit/00e0b0b8064b70eeca0cfe8b27123c4cc47f6eb7))
* **windows:** pick IIS and SQL overlays by role ([4048fb3](https://github.com/hyperi-io/hyperi-agent/commit/4048fb331cd496a556a56ad4cac768c26cd7920a))
* **windows:** refresh the WEF level query files ([35d7379](https://github.com/hyperi-io/hyperi-agent/commit/35d7379b80e08467bfbf33e2b466ceb055e1a22e))
* **windows:** render local events' message text ([485d850](https://github.com/hyperi-io/hyperi-agent/commit/485d850e2e9cfa4ce34b09b9637b326e1d6b4b65))
* **windows:** report audit settings that are off ([18d3ccb](https://github.com/hyperi-io/hyperi-agent/commit/18d3ccb8f9133917a9957c1e5f010a5e5249c1e9))
* **windows:** run the service at low priority ([1e2eed8](https://github.com/hyperi-io/hyperi-agent/commit/1e2eed8159cecfbbfffbe9da55b783a69444c579))
* **windows:** share Event Log test cleanup ([e3e8623](https://github.com/hyperi-io/hyperi-agent/commit/e3e8623644c179add6d87c4b548fe65838492089))
* **windows:** show the HyperI wizard when the MSI is opened ([fe9c604](https://github.com/hyperi-io/hyperi-agent/commit/fe9c604b021e13742db0ce22296522ab6976781f))
* **windows:** trust service SID in the ACL check ([6578c56](https://github.com/hyperi-io/hyperi-agent/commit/6578c5669977cb962fdb58c65ac65d217621cd38))

## [0.2.0](https://github.com/hyperi-io/hyperi-agent/compare/v0.1.0...v0.2.0) (2026-11-22)

### Features

* ship the hyperi-agent log agent for Windows, Linux and macOS ([5632d0c](https://github.com/hyperi-io/hyperi-agent/commit/5632d0c14359c5dc941108d263a701979f5422fa))

### Bug Fixes

* read PostgreSQL, slapd and Windows logs ([10a7922](https://github.com/hyperi-io/hyperi-agent/commit/10a79226d08e25cd90ce62e0756c4cdbf3879ebf))
* **windows:** pin the release update key and bump url ([d31b548](https://github.com/hyperi-io/hyperi-agent/commit/d31b5485d8267f8aef1905674140bce69051edd3))
