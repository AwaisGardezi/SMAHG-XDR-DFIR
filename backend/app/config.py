"""Central configuration for SMAHG XDR-DFIR.

All values can be overridden with environment variables or a `.env` file.
Defaults are chosen so the stack runs with zero external services:
SQLite instead of PostgreSQL, a local filesystem bucket instead of MinIO/S3.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Settings that hold a filesystem path but are typed `str`, so the `Path`
#: branch of `_resolve_relative_paths` cannot see them. See that method.
_PATH_LIKE_STRINGS = frozenset({
    "sandbox_vm_base_image",
    "sandbox_vm_ssh_key",
    "sandbox_vm_iso",
})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"), env_file_encoding="utf-8", extra="ignore"
    )

    @field_validator("*", mode="after")
    @classmethod
    def _resolve_relative_paths(cls, value: Any, info: Any) -> Any:
        """Anchor any relative path in the environment to the repository root.

        Every `Path` field in this class has an **absolute** default built from
        `REPO_ROOT`, so a relative value can only come from `.env` or the
        environment — and it was then used verbatim, resolved against whatever
        the process's working directory happened to be. The server is launched
        from `backend/` while every asset it needs lives at the repository root,
        so `SANDBOX_WINRAR_DIR=tools/winrar` silently resolved to
        `backend/tools/winrar`, which does not exist.

        That failure is *invisible by construction*: the only consumer is an
        `if path.exists():` guard around pushing the bundled UnRAR into the
        guest, so the branch was simply skipped and password-protected RAR
        archives were never extracted inside the VM — no error, no warning, and
        a report that looks like a container that would not open.

        The concern was already known: `_ssh_key_args()` and two base-image
        lookups each resolve a relative setting against `REPO_ROOT` by hand.
        `sandbox_winrar_dir` was the copy nobody remembered. Resolving here
        makes those three guards redundant (they are left in place as no-ops
        rather than deleted, so a future change to this validator still fails
        safe) and means a new path setting cannot reintroduce the bug.

        A config path must not depend on where the process was started.
        """
        if isinstance(value, Path) and not value.is_absolute():
            return REPO_ROOT / value
        # A few path settings are typed `str` because callers test them for
        # emptiness (`if not settings.sandbox_vm_base_image:`) and `Path("")` is
        # `Path(".")`, which is truthy. Resolve them without changing the type.
        if isinstance(value, str) and value and info.field_name in _PATH_LIKE_STRINGS:
            p = Path(value)
            if not p.is_absolute():
                return str(REPO_ROOT / p)
        return value

    app_name: str = "SMAHG XDR-DFIR"
    version: str = "1.0.0"
    api_prefix: str = "/api/v1"

    # --- Storage / database -------------------------------------------------
    database_url: str = f"sqlite:///{(REPO_ROOT / 'data' / 'smahg.db').as_posix()}"
    storage_dir: Path = REPO_ROOT / "storage"
    data_dir: Path = REPO_ROOT / "data"
    rules_dir: Path = REPO_ROOT / "rules" / "yara"
    sigma_rules_dir: Path = REPO_ROOT / "rules" / "sigma"
    max_upload_mb: int = 100

    # --- Redis ---------------------------------------------------------------
    redis_url: str = "redis://localhost:6379/0"

    # --- S3 / MinIO ---------------------------------------------------------
    minio_endpoint: str = ""  # e.g. localhost:9000
    minio_access_key: str = "smahg"
    minio_secret_key: str = "smahg-secret"
    minio_region: str = "us-east-1"
    minio_use_ssl: bool = False
    s3_bucket: str = "smahg"

    # --- Celery --------------------------------------------------------------
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # --- Analysis execution --------------------------------------------------
    # How a submitted analysis is actually executed:
    #   auto      -> Celery when a *live worker* answers the broker, else
    #                in-process (the default, so a single-node install works)
    #   inprocess -> always run in this process
    #   celery    -> always enqueue; a worker is required
    # The distinction matters because "the broker is reachable" is not "a worker
    # is running": with Redis up purely for caching and no Celery worker, an
    # auto-dispatched analysis is queued forever and the UI shows a spinner that
    # never resolves.
    analysis_execution_mode: str = "auto"
    # A positive worker probe is trusted for this many seconds so dispatch does
    # not pay a broker round-trip on every submission.
    celery_worker_probe_ttl_seconds: float = 30.0

    # --- Stripe payments -----------------------------------------------------
    stripe_secret_key: str = ""
    stripe_publishable_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_api_version: str = "2024-12-18.acacia"

    # --- MFA / 2FA -----------------------------------------------------------
    mfa_enabled: bool = True
    totp_issuer: str = "SMAHG XDR-DFIR"

    # --- Email verification --------------------------------------------------
    email_verification_required: bool = True
    email_verification_token_minutes: int = 30

    # --- JWT key rotation ----------------------------------------------------
    jwt_secret: str = "dev-only-secret-change-me-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480  # 8h
    jwt_refresh_expire_days: int = 30

    # --- Audit log retention -------------------------------------------------
    audit_log_retention_days: int = 365

    # --- GDPR ----------------------------------------------------------------
    data_export_max_days: int = 90
    account_deletion_grace_days: int = 30

    # --- Health check --------------------------------------------------------
    health_check_redis: bool = True
    health_check_minio: bool = True

    # --- Community YARA corpus ----------------------------------------------
    # `scripts/update_yara_rules.py` (and POST /yara/rules/update) downloads
    # public signature repositories into `rules_dir/community/<owner>__<repo>/`.
    # They are ordinary rule files once written, so nothing downstream needs to
    # know where they came from — but the switch below lets an air-gapped or
    # tightly-scoped deployment drop them from the set without deleting them.
    yara_community_enabled: bool = True
    #: Cap on how many rule files a single update may write. The two default
    #: repositories ship ~1170 files covering ~7900 rule identifiers; the cap
    #: exists so a future source cannot quietly multiply the scan cost.
    yara_update_max_rules: int = 2500
    #: Per-repository HTTP timeout. The tarball route is one request per repo
    #: (measured at ~1.9 MB / 1.4 MB, about a second each).
    yara_update_timeout: float = 120.0
    #: Compile the downloaded corpus with the real engine before it lands, and
    #: refuse anything the *scanner* could not compile. A rule that lands but
    #: cannot be compiled is worse than a rule that was never downloaded.
    yara_update_verify_compile: bool = True
    #: Compile the enabled rule set in a background thread at startup, so the
    #: first analysis after a deploy does not pay the cold cost (~15 s for 1267
    #: files, plus ~8 s to build the single-pass artifact).
    #:
    #: Off in the test suite. The suite's whole design is hermeticity, and this
    #: spawns a daemon thread that opens its own database session inside the app
    #: lifespan and outlives the `TestClient` that started it — a background
    #: reader competing with whatever the next test is writing. A warm-up that
    #: makes a test suite nondeterministic is not worth the seconds it saves.
    yara_warm_cache_on_startup: bool = True

    # --- Auth ----------------------------------------------------------------
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = "admin123"  # change on first login!

    # --- Keycloak OIDC -------------------------------------------------------
    keycloak_enabled: bool = False
    keycloak_server_url: str = "http://localhost:8080"
    keycloak_realm: str = "master"
    keycloak_client_id: str = "smahg"
    keycloak_client_secret: str = ""
    keycloak_discovery_url: str = ""

    # --- OAuth 2.0 / External Providers -------------------------------------
    # Google OAuth 2.0 credentials (from Google Cloud Console) — NEVER hardcode
    # real secrets here; provide them via environment variables / .env.
    google_client_id: str = ""
    google_client_secret: str = ""

    # --- Service URLs (used to build OAuth redirect URIs) --------------------
    backend_url: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:5173"

    # --- SMTP / Email --------------------------------------------------------
    smtp_enabled: bool = False
    smtp_host: str = "smtp.example.com"
    smtp_port: int = 587
    smtp_use_tls: bool = True
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "no-reply@smahg.local"

    # --- External intelligence ----------------------------------------------
    malwarebazaar_url: str = "https://mb-api.abuse.ch/api/v1/"
    malwarebazaar_timeout: float = 20.0
    # Optional MalwareBazaar API key (required since 2025 for get_info queries;
    # without it the connector records provider-unreachable -> verdict unknown).
    malwarebazaar_api_key: str = ""
    intel_cache_hours: float = 24.0

    # VirusTotal API (optional, enhances external intel to match VT/Any.run feature set)
    virustotal_api_key: str = ""
    virustotal_timeout: float = 30.0

    # MalwareBazaar sample feed (requires an API key since 2025).
    malwarebazaar_recent_limit: int = 100

    # --- URLhaus (abuse.ch) ----------------------------------------------------
    urlhaus_base_url: str = "https://urlhaus-api.abuse.ch/v2/"
    urlhaus_timeout: float = 60.0
    urlhaus_recent_limit: int = 200

    # --- ThreatFox (abuse.ch) --------------------------------------------------
    threatfox_base_url: str = "https://threatfox-api.abuse.ch/api/v1/"
    threatfox_timeout: float = 30.0
    threatfox_recent_days: int = 1

        # --- Security news feed (RSS aggregation) ---------------------------------
    # Comma-separated feed URLs used by the News page.
    # General infosec + malware analysis + DFIR-specific sources.
    news_feeds: str = (
        "https://feeds.feedburner.com/TheHackersNews,"
        "https://www.bleepingcomputer.com/feed/,"
        "https://www.malwarebytes.com/blog/feed,"
        "https://isc.sans.edu/rssfeed_full.xml,"
        "https://krebsonsecurity.com/feed/,"
        "https://www.crowdstrike.com/blog/blog/rss,"
        "https://unit42.paloaltonetworks.com/feed/,"
        "https://www.talosintelligence.com/documents/TalosInsightBlog/rss,"
        "https://www.sophos.com/en-us/mediacenter/news-and-media-analysis,"
        "https://www.eset.com/int/threat-center/rss,"
        "https://www.trend.com/en_us/research/security-research--predictions---rss.xml,"
        "https://www.cisa.gov/news-events/news/rss,"
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog/rss,"
        "https://research.washtub.com/blog/rss,"
        "https://blogs.vmware.com/security/feed"
    )
    news_refresh_minutes: int = 30
    news_max_per_feed: int = 25

    # --- Sandbox (behavioral detonation) --------------------------------------
    # `auto` selects the best backend present on this host:
    #   docker (disposable, network-isolated container) > qemu > vbox > none.
    # VM backends (qemu/vbox) require a hypervisor + guest image to be provisioned
    # on this machine; `docker` is the runnable fallback that works today.
    sandbox_enabled: bool = False
    sandbox_backend: str = "auto"  # auto | docker | qemu | vbox | none
    sandbox_timeout_seconds: int = 60
    # How long a single in-guest *preparation* step may take. One step is either
    # one SSH call running a long PowerShell block (the hardening script, the
    # anti-evasion script) or one file transfer into the guest (7z, UnRAR, the
    # agent, Sysmon, the sample). All of them are far heavier than they look.
    #
    # This was 180 s hard-coded, and a real run proved that too tight.
    # `SBX-2026-000078` failed `SANDBOX_RUNNING` with `TimeoutExpired ... timed
    # out after 180 seconds` on the hardening script, on a host with ~700 MB
    # free — the guest was paging, so stopping five services took minutes. The
    # detonation itself was fine (the same host produced runs of 5 processes and
    # 21 network events), and the analysis was aborted by a setup step, not by
    # the sample. A `TimeoutExpired` here is raised, not returned, so it escaped
    # a function documented as "best effort, never raises" and took the whole
    # analysis with it.
    #
    # Transfers were the same mistake with smaller constants: `ANL-2026-000052`
    # died on `[IO.File]::WriteAllBytes('C:\smahg\7z\7z.exe', ...)` timing out at
    # 60 s — the guest was paging, and the base64 decode *writes an executable to
    # disk*, so Defender's real-time scanner is in the path. 768 KB of base64 is
    # nothing; a paging guest running a file-write through an antivirus is not.
    #
    # Deliberately generous for the same reason `sandbox_vm_boot_wait_seconds`
    # is: this bounds a *wedged* guest, not a slow one. Generosity is only safe
    # because the phase is separately bounded — see
    # `sandbox_guest_prep_budget_seconds`.
    sandbox_guest_setup_timeout_seconds: int = 600
    # The whole guest-preparation phase (every script *and* every transfer), as
    # one wall-clock budget. Per-step caps alone cannot bound the phase: a paging
    # guest can exceed a generous constant on *every* step in turn, and the sum is
    # what leaves a healthy run looking abandoned to `reconcile_abandoned()`.
    #
    # This is the number `run_ceiling_seconds()` needs, and the reason the
    # per-step caps can be generous without the ceiling having to enumerate how
    # many steps the code happens to make today. Three times a single step:
    # enough for hardening + anti-evasion + the transfers on a loaded host, not
    # enough to hide a wedged one.
    sandbox_guest_prep_budget_seconds: int = 1800
    sandbox_network_isolated: bool = True
    sandbox_workdir: Path = REPO_ROOT / "data" / "sandbox"
    sandbox_image: str = "smahg/sandbox:latest"
    # QEMU / VirtualBox VM configuration (used when those backends are enabled).
    sandbox_vm_base_image: str = ""  # path to a clean snapshot/base disk image
    sandbox_vm_guest_user: str = "smahg"
    sandbox_vm_guest_pass: str = ""
    sandbox_vm_ssh_key: str = ""  # path to SSH private key (preferred over sshpass)
    sandbox_vm_host_port: int = 2222
    # Windows 10 sandbox image (provides infrastructure/sandbox/setup-win10-vm.ps1).
    sandbox_vm_iso: str = ""  # path to the Windows 10 installer ISO
    sandbox_vm_name: str = "smahg-win10-base"
    sandbox_vm_image_index: int = 6  # Windows 10 Pro in the consumer 22H2 ISO
    sandbox_vm_cpus: int = 4
    sandbox_vm_memory_mb: int = 4096
    # A guest whose RAM the host cannot actually back does not fail loudly: the
    # Windows guest boots so slowly that sshd never answers inside
    # `sandbox_vm_boot_wait_seconds`, and the run dies with the opaque
    # "Windows guest SSH did not come up in time" after burning the whole
    # timeout. Refuse to boot when free host RAM is below this fraction of the
    # guest's configured RAM; between that and 100% the run proceeds with a
    # warning (VirtualBox overcommits, and a tight host often still works).
    sandbox_host_memory_min_free_ratio: float = 0.5
    # Absolute floor, in MB, applied *on top of* the ratio above — the preflight
    # refuses below `max(this, guest_mb * sandbox_host_memory_min_free_ratio)`.
    # The ratio alone cannot express a floor for a small guest: a 1 GB guest
    # yields a 512 MB requirement, which on a host that is also running a
    # browser and an IDE is unreachable even though the guest would boot.
    sandbox_host_memory_min_free_mb: int = 512
    # Escape hatch for a host that is genuinely short on *free physical* RAM but
    # has ample *commit* headroom (a large page file that is barely used). The
    # guest is then backed partly by the page file: it boots slowly, but it
    # boots. Off by default, because the cost of being wrong is a seven-minute
    # timeout — this is an operator's deliberate call about a host they know,
    # not something the platform should assume. When on, the preflight proceeds
    # below the floor only if commit headroom can back the guest with the floor
    # still left over, and says so loudly in the log and in `host_memory_status`.
    sandbox_host_memory_allow_commit_override: bool = False
    # How often to sweep for detonations whose worker thread has died without
    # finalising its run. `recover_stale()` only runs at startup, so a worker
    # that dies *while the server is up* — which any `BaseException` does,
    # silently — leaves its run reading RUNNING with no reason recorded. Set to
    # 0 to disable the sweep (tests do, to stay hermetic).
    sandbox_reconcile_seconds: int = 30
    sandbox_vm_disk_mb: int = 65536  # 64 GiB (Dynamic: only used blocks consume disk)
    sandbox_vm_boot_mode: str = "headless"  # headless | gui (gui shows the live VM)
    sandbox_vm_max_archive_entries: int = 128
    sandbox_vm_max_artifact_mb: int = 64

    # --- Evidence carry-over (detonation reuse) ------------------------------
    # A detonation costs minutes of host time and produces telemetry that is a
    # property of the *sample*, not of the analysis that happened to trigger it.
    # Re-running an identical sample therefore buys nothing but another chance
    # to fail on a memory-starved host. When a COMPLETED run for the same
    # sample is still inside the window and its evidence is still on disk, the
    # pipeline adopts it: the run is re-linked to the new analysis and its
    # telemetry is replayed through behaviour processing, detections, IOC
    # extraction and scoring exactly as if it had just been produced.
    #
    # This is recorded, never silent — the stage detail carries
    # `reused_from`, and the timeline says so in words, so a reused verdict is
    # always distinguishable from a freshly observed one.
    sandbox_reuse_evidence: bool = True
    sandbox_reuse_window_hours: int = 24

    # --- Analysis modes (static / dynamic / both) -----------------------------
    # The pipeline has always run static analysis and, when a detonation backend
    # exists, dynamic analysis as well. These two switches make each half an
    # explicit operator choice rather than an emergent property of the host:
    # `static` runs the fastest, no-VM, offline-capable half on its own; `both`
    # (the default) is the full pipeline; turning *both* off is refused by the
    # pipeline (an analysis that evaluates nothing must not score BENIGN).
    #
    # Dynamic analysis is still skipped with an explicit reason when no backend
    # is available, so leaving it on never fails an analysis on a host with no
    # hypervisor — it degrades to static only, visibly.
    analysis_static_enabled: bool = True
    analysis_dynamic_enabled: bool = True

    # --- Connectivity ---------------------------------------------------------
    # `True` (default) allows the pipeline's external intelligence lookup to
    # reach MalwareBazaar. `False` is the air-gapped mode: nothing in the
    # analysis pipeline touches the network, the lookup serves only what is
    # already cached locally, and records its verdict as `unknown` with the
    # reason "offline" rather than a transport error. Static analysis, YARA and
    # a sandbox detonation all continue to work with no internet access.
    intel_online_enabled: bool = True

    # --- Deep static tools (CAPA / FLOSS) -------------------------------------
    # Both are packaged launchers that spawn children, and on a host where one
    # of them cannot finish it must not be able to hold an analysis open-ended.
    # They are bounded individually and run **concurrently**, so the static
    # stage costs roughly `max(capa, floss)` rather than the sum. Lower these
    # for a faster demo; raise them if your host is genuinely slow and the
    # capability output matters more than latency.
    capa_timeout_seconds: float = 90.0
    floss_timeout_seconds: float = 90.0

    # --- Memory limits --------------------------------------------------------
    # Samples up to this size are read into memory once (the static analyser,
    # string extractor and YARA all want the bytes). Larger samples are streamed
    # from disk instead, which keeps a 100 MB upload from adding 100 MB to the
    # resident set for the whole run — the memory the guest VM needs. YARA and
    # the string extractor read the file path, so nothing requires the full
    # buffer in RAM except pefile, which gets the bytes only for the (small)
    # samples that fit under this cap.
    analysis_max_sample_inmemory_mb: int = 64

    # --- Sentinel ML (local, explainable PE classifier) -----------------------
    # EMBER-style features + a LightGBM booster. The model is optional and
    # entirely local: no API key, no GPU, no network. When it is not installed
    # the analyzer records ML_DETECTION as SKIPPED with a reason instead of
    # inventing a probability.
    ml_enabled: bool = True
    #: Active model directory: ``sentinel.txt``, ``manifest.json`` and
    #: ``manifest.sig`` live here. The training/installation script writes it.
    ml_model_dir: Path = REPO_ROOT / "data" / "ml"
    #: Ed25519 key used to sign the model manifest and every verdict
    #: attestation. Generated on first use; the private key never leaves the
    #: host and the public key is served for independent verification.
    ml_key_dir: Path = REPO_ROOT / "data" / "ml" / "keys"
    #: Probability bands. Below ``ml_uncertain_low`` is BENIGN; the grey zone
    #: up to ``ml_threshold`` is UNCERTAIN; above it is SUSPICIOUS; above
    #: ``ml_malicious_threshold`` is MALICIOUS.
    ml_uncertain_low: float = 0.35
    ml_threshold: float = 0.5
    ml_suspicious_threshold: float = 0.65
    ml_malicious_threshold: float = 0.9
    #: A confident model may raise a low deterministic score, never lower one:
    #: missing evidence is not evidence of benign behaviour. The adjustment is
    #: capped and reported as its own line in the risk breakdown.
    ml_risk_adjustment_enabled: bool = True
    ml_risk_adjustment_max: float = 6.0
    #: Feature extraction is CPU-bound and keeps the file in memory; larger
    #: samples are skipped explicitly rather than silently truncated.
    ml_max_sample_mb: int = 32
    #: Refuse predictions from a model whose manifest signature does not verify.
    #: An operator importing a model by hand can opt out; the verdict then
    #: records that it is unsigned.
    ml_allow_unsigned: bool = False
    #: Share of the file the PE layout must account for before a *negative*
    #: verdict is trusted. EMBER features describe headers, sections, imports and
    #: directories; a 40 KB stub carrying a 6 MB overlay (installer, dropper,
    #: packed payload) reaches the model as a small, orderly, innocent-looking
    #: program. Below this ratio a BENIGN/SUSPICIOUS result is withheld and the
    #: stage reports UNCERTAIN with the coverage numbers, because the payload the
    #: analyst cares about was never scored. A positive verdict is never withheld.
    ml_min_coverage: float = 0.5
    #: Error rate the conformal prediction set is built at. The model's manifest
    #: carries a quantile per calibrated level; the verdict reports the labels
    #: that survive at this alpha, with the guarantee ``P(true label in set) >=
    #: 1 - alpha``. 0.05 is the usual triage trade-off: 5% marginal error on the
    #: set, fewer files needing a human than 0.01, fewer mistakes than 0.10.
    ml_conformal_alpha: float = 0.05

    # --- Reports --------------------------------------------------------------
    # Where the rendered HTML investigation report is written at the end of an
    # analysis. The document is also renderable on demand from the stored
    # analysis, so this file is a convenience artefact, not the source of truth:
    # losing it costs nothing and a write failure never fails an analysis.
    report_dir: Path = REPO_ROOT / "data" / "reports"
    # Render a detailed PDF alongside the HTML at the end of every analysis. The
    # generator is pure Python (services/report_pdf.py) so it works offline and
    # with no extra dependency; disabling it only skips the extra render.
    report_pdf_enabled: bool = True

    # --- Archive handling -----------------------------------------------------
    # Malware is nearly always shipped inside a password-protected container.
    # MalwareBazaar / VirusTotal / Any.run all use the password `infected`, so
    # that is the first candidate; comma-separate to try several in order.
    sandbox_archive_password: str = "infected,malware,virus,password,1234,infected!"
    # Total bytes we are willing to unpack from one archive (zip-bomb guard).
    sandbox_archive_max_total_mb: int = 8192
    # Extracted bytes retained in memory so an artifact can be streamed into the
    # guest instead of re-read from disk. This matters on a Windows host: the
    # host antivirus quarantines the extracted file within a second, and a
    # disk-based transfer then fails even though extraction succeeded. Set to 0
    # to always transfer from disk.
    sandbox_archive_inmemory_max_mb: int = 64

    # --- In-guest archive extraction (WinRAR, watched live) ------------------
    # When the submitted sample is a container (zip/rar/7z/...), push the
    # archive itself into the guest, let the bundled free UnRAR (or WinRAR
    # already installed in the base image) extract it *inside* the VM and then
    # execute every artifact — with both the extraction and each execution
    # streamed live to the console. When False (or when no extractor is
    # available in the guest) the host-side parser in `archive.py` unpacks and
    # the driver pushes each artifact individually (previous behaviour).
    sandbox_archive_extract_in_guest: bool = True
    # Local directory bundled into the guest as C:\smahg\winrar\ — the official
    # free UnRAR command-line utility (redistributable unmodified) and any
    # WinRAR binaries you are entitled to distribute.
    sandbox_winrar_dir: Path = REPO_ROOT / "tools" / "winrar"
    # Guest paths probed *first* (a base image with WinRAR installed is the
    # most realistic — WinRAR is what a real user drags files onto). The
    # bundled copy is the last resort. Semicolon-separated.
    sandbox_winrar_guest_paths: str = (
        "C:\\Program Files\\WinRAR\\UnRAR.exe;"
        "C:\\Program Files (x86)\\WinRAR\\UnRAR.exe;"
        "C:\\Program Files\\WinRAR\\WinRAR.exe;"
        "C:\\Program Files (x86)\\WinRAR\\WinRAR.exe"
    )
    # How often the host polls the guest's live event stream (events.jsonl)
    # while the in-guest agent is running.
    sandbox_live_event_poll_seconds: float = 1.5

    # --- Screen recording (the downloadable detonation video) -----------------
    sandbox_record_video: bool = True
    sandbox_video_fps: int = 10
    sandbox_video_max_seconds: int = 600
    # Take an extra desktop screenshot every N seconds while the sample runs, so
    # the console has a real frame timeline even if video capture is unavailable.
    sandbox_screenshot_interval_seconds: int = 5
    # Behavioural baseline subtraction: remove the OS's own background events so
    # the report shows what the sample did, not Windows servicing noise. A
    # learned baseline (control run / analyst-promoted run) is stored per
    # execution scope; `tolerance` is the fraction of extra occurrences removed
    # beyond the baseline count before an event is considered sample-caused.
    sandbox_baseline_enabled: bool = True
    sandbox_baseline_tolerance: float = 0.25
    # Extra grace on top of the sample timeout while waiting for the in-guest
    # agent to finish. The agent baselines the filesystem before and after
    # execution, which is genuinely slow, so a tight budget deletes the task
    # mid-run and the run comes back with no telemetry at all.
    sandbox_vm_agent_grace_seconds: int = 300
    # How long to wait for a freshly booted clone's guest SSH to answer.
    # Deliberately decoupled from the sample execution timeout: a Windows 10
    # clone boot + sshd startup takes 3-6 minutes on modest hardware, and
    # tying this to the 60s execution budget used to abort perfectly healthy
    # boots with "Windows guest SSH did not come up in time".
    sandbox_vm_boot_wait_seconds: int = 420
    # Anti-evasion: hide VM artifacts and randomise guest identity per run.
    # Disabling this makes detonation faster but lets malware detect the sandbox.
    sandbox_anti_evasion_enabled: bool = True
    # Artifact retention: how many of the newest finished runs keep their large
    # forensic artifacts (memory.dmp / capture.pcap). Older runs have them
    # pruned — the parsed analysis results stay in the database. Without this
    # a single 4 GiB guest memory dump per run fills the host disk.
    sandbox_artifact_retention_runs: int = 2

    # --- Retro-hunting (apply the current rule set to the historical corpus) ---
    # On by default: a hunt is the only path by which a rule shipped after a
    # sample was analysed can surface against it, so leaving it off would make
    # that class of hit permanently invisible on an appliance.
    retro_hunt_enabled: bool = True
    # Automatic (scheduler / post-rule-sync) hunts run no more often than this.
    # A hunt re-scans every stored sample's bytes, so the interval is a cost
    # control as much as a freshness one.
    retro_hunt_interval_minutes: int = 360
    # Cap on samples a single hunt examines. The corpus is unbounded in
    # principle; a hunt must degrade to "the most recent N" rather than run for
    # an hour. Newest-first, because a new rule is most likely to matter for
    # recent samples.
    retro_hunt_max_samples: int = 500
    # Network intel re-check during a hunt. Off by default: an automatic hunt
    # that reached a provider per sample would turn a background sweep into a
    # throttled, network-dependent job. Manual hunts may opt in per request.
    retro_hunt_recheck_intel: bool = False

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def oauth_google_redirect_uri(self) -> str:
        return f"{self.backend_url}{self.api_prefix}/auth/oauth/google/callback"

    @property
    def oauth_keycloak_redirect_uri(self) -> str:
        return f"{self.backend_url}{self.api_prefix}/auth/oauth/keycloak/callback"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()