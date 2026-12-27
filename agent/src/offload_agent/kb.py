"""Local SQLite FTS5 knowledge base for Offload rules and storage concepts.

Contains only curated rule and concept cards — never user file paths or contents.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Self

_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
_MAX_QUERY_TOKENS = 16


@dataclass(frozen=True, slots=True)
class KnowledgeCard:
    """Curated explanation card for a deterministic rule or storage concept."""

    card_id: str
    rule_id: str | None
    title: str
    keywords: str
    summary: str
    catch: str
    official_method: str


DEFAULT_CARDS: tuple[KnowledgeCard, ...] = (
    KnowledgeCard(
        card_id="os-critical-system",
        rule_id="os-critical-system",
        title="Critical Windows System Stores (do not touch)",
        keywords=(
            "System32 SysWOW64 WinSxS Boot Installer servicing pagefile hiberfil swapfile Recovery"
        ),
        summary=(
            "Core Windows OS components, boot stores, component store (WinSxS), and "
            "paging/hibernation files. Labeled `do not touch`."
        ),
        catch="Modifying or deleting these directly can prevent Windows from booting or updating.",
        official_method=(
            "Leave untouched; manage virtual memory or hibernation only via Windows settings."
        ),
    ),
    KnowledgeCard(
        card_id="os-windows-root",
        rule_id="os-windows-root",
        title="Windows and Windows.old Directories (remove by the official method)",
        keywords="Windows Windows.old System Storage Disk Cleanup",
        summary=(
            "Files under the active Windows directory or previous Windows.old upgrade backups. "
            "Labeled `remove by the official method`."
        ),
        catch="Manual deletion breaks OS servicing, rollbacks, or system permissions.",
        official_method="Windows Settings -> System -> Storage / Disk Cleanup",
    ),
    KnowledgeCard(
        card_id="os-program-files",
        rule_id="os-program-files",
        title="Program Files Installations (remove by the official method)",
        keywords="Program Files Program Files (x86) Installed apps uninstaller",
        summary=(
            "Installed Windows applications under Program Files. "
            "Labeled `remove by the official method`."
        ),
        catch="Deleting folders directly leaves broken registry entries, services, and shortcuts.",
        official_method="App uninstaller or Windows Settings -> Installed apps",
    ),
    KnowledgeCard(
        card_id="steam-library",
        rule_id="steam-library",
        title="Steam Game Library (remove by the official method)",
        keywords="SteamLibrary steamapps common games move",
        summary=(
            "Steam game library folders at a drive root (`\\SteamLibrary`). "
            "Labeled `remove by the official method`."
        ),
        catch=(
            "Manually moving files desynchronizes Steam manifests and triggers full re-downloads."
        ),
        official_method="Steam -> Settings -> Storage -> Move",
    ),
    KnowledgeCard(
        card_id="docker-wsl",
        rule_id="docker-wsl",
        title="Docker Desktop WSL2 Disk Store (remove by the official method)",
        keywords="Docker WSL2 vhdx ext4.vhdx wsl export import",
        summary=(
            "Docker Desktop WSL2 virtual disk directory (`AppData\\Local\\Docker\\wsl`). "
            "Labeled `remove by the official method`."
        ),
        catch="Direct deletion destroys container images, volumes, and WSL virtual disks.",
        official_method="Docker Desktop settings or wsl --export / --import",
    ),
    KnowledgeCard(
        card_id="recycle-bin",
        rule_id="recycle-bin",
        title="Windows Recycle Bin (safe with a catch)",
        keywords="Recycle Bin $Recycle.Bin deleted files",
        summary="Per-drive `$Recycle.Bin` holding deleted items pending permanent removal.",
        catch="Emptying frees space permanently; deleted items can no longer be restored.",
        official_method="Empty Recycle Bin",
    ),
    KnowledgeCard(
        card_id="cache-browser",
        rule_id="cache-browser",
        title="Browser Profile Cache (usually safe to remove)",
        keywords="Chrome Edge Firefox Cache Code Cache cache2 browser",
        summary=(
            "Cached web assets for Chrome, Edge (`Cache`, `Code Cache`), and Firefox (`cache2`). "
            "Bookmarks, passwords, and profile data are outside these leaf folders."
        ),
        catch="Sites reload cached assets on next visit; minor temporary slowdown.",
        official_method="Browser settings -> Delete browsing data (cached files)",
    ),
    KnowledgeCard(
        card_id="cache-pip",
        rule_id="cache-pip",
        title="Python pip Cache (usually safe to remove)",
        keywords="pip python wheel http cache AppData Local pip",
        summary="Downloaded wheels and HTTP cache stored by `pip`.",
        catch="Packages must be re-downloaded when installing offline or uncached versions.",
        official_method="pip cache purge",
    ),
    KnowledgeCard(
        card_id="cache-user-temp",
        rule_id="cache-user-temp",
        title="User Temporary Folder (usually safe to remove)",
        keywords="Temp AppData Local Temp temporary files locked",
        summary="Per-user temporary files directory (`AppData\\Local\\Temp`).",
        catch="Active temporary files may be locked by running applications and must be skipped.",
        official_method="Clear temp files (skip locked)",
    ),
    KnowledgeCard(
        card_id="cache-npm",
        rule_id="cache-npm",
        title="npm Package Cache (usually safe to remove)",
        keywords="npm npm-cache nodejs javascript cache",
        summary="Content-addressable download cache maintained by `npm`.",
        catch="Next `npm install` without a warm cache will re-download tarballs.",
        official_method="npm cache clean --force",
    ),
    KnowledgeCard(
        card_id="cache-uv",
        rule_id="cache-uv",
        title="uv Package Cache (usually safe to remove)",
        keywords="uv python astral cache wheel",
        summary="Package and wheel cache managed by `uv` (`AppData\\Local\\uv\\cache`).",
        catch="Future `uv` installs will re-download or rebuild uncached wheels.",
        official_method="uv cache clean",
    ),
    KnowledgeCard(
        card_id="cache-yarn",
        rule_id="cache-yarn",
        title="Yarn Package Cache (usually safe to remove)",
        keywords="yarn javascript nodejs cache",
        summary="Downloaded package archive cache for Yarn (`AppData\\Local\\Yarn\\Cache`).",
        catch="Packages must be fetched again from the registry on next install.",
        official_method="yarn cache clean",
    ),
    KnowledgeCard(
        card_id="cache-pnpm",
        rule_id="cache-pnpm",
        title="pnpm Store Cache (usually safe to remove)",
        keywords="pnpm pnpm-cache store prune hardlinks",
        summary="Local pnpm package store cache (`AppData\\Local\\pnpm-cache`).",
        catch="Pruning removes unreferenced packages; future installs re-download them.",
        official_method="pnpm store prune",
    ),
    KnowledgeCard(
        card_id="cache-nuget",
        rule_id="cache-nuget",
        title="NuGet v3 HTTP Cache (usually safe to remove)",
        keywords="nuget dotnet v3-cache packages",
        summary="NuGet HTTP cache (`AppData\\Local\\NuGet\\v3-cache`) regenerated on restore.",
        catch="Next `dotnet restore` re-fetches package metadata and archives.",
        official_method="dotnet nuget locals all --clear",
    ),
    KnowledgeCard(
        card_id="cache-crashdumps",
        rule_id="cache-crashdumps",
        title="Application Crash Dumps (usually safe to remove)",
        keywords="CrashDumps dmp crash dump debug",
        summary="Local Windows application crash dump files (`AppData\\Local\\CrashDumps`).",
        catch="Removes post-mortem dumps needed only if actively debugging a past crash.",
        official_method="Delete old crash dumps",
    ),
    KnowledgeCard(
        card_id="cache-gpu-shader",
        rule_id="cache-gpu-shader",
        title="GPU Shader Cache (usually safe to remove)",
        keywords="D3DSCache NVIDIA DXCache GLCache shader gpu",
        summary=(
            "Compiled Direct3D and OpenGL shader caches (`D3DSCache`, NVIDIA `DXCache`/`GLCache`)."
        ),
        catch="Games and apps may stutter briefly while recompiling shaders on first run.",
        official_method="Disk Cleanup / GPU driver cache",
    ),
    KnowledgeCard(
        card_id="cache-spotify",
        rule_id="cache-spotify",
        title="Spotify Offline Cache (safe with a catch)",
        keywords="Spotify offline music cache LocalCache",
        summary="Spotify Store app offline tracks and streaming cache.",
        catch="Clearing or relocating forces Spotify to re-download offline playlists and tracks.",
        official_method="Spotify -> Settings -> Storage -> Offline storage location",
    ),
    KnowledgeCard(
        card_id="user-downloads",
        rule_id="user-downloads",
        title="User Downloads Folder (safe with a catch)",
        keywords="Downloads known folder installers archives",
        summary="User `Downloads` directory, often a large source of old installers and archives.",
        catch=(
            "Frequently holds personal documents, installers, or archives you still intend to keep."
        ),
        official_method="Downloads Properties -> Location (Known Folder Move)",
    ),
    KnowledgeCard(
        card_id="models-ollama",
        rule_id="models-ollama",
        title="Ollama Model Weights (safe with a catch)",
        keywords="Ollama OLLAMA_MODELS llm weights gguf blobs",
        summary="Local LLM model blobs and manifests under `.ollama\\models`.",
        catch="Deleting forces multi-gigabyte model re-downloads; relocate via `OLLAMA_MODELS`.",
        official_method="Set OLLAMA_MODELS environment variable",
    ),
    KnowledgeCard(
        card_id="models-huggingface",
        rule_id="models-huggingface",
        title="Hugging Face Model Cache (safe with a catch)",
        keywords="Hugging Face HF_HOME hub transformers safetensors models",
        summary=(
            "Cached model weights and snapshots under `.cache\\huggingface` or "
            "`AppData\\Local\\huggingface\\hub`."
        ),
        catch="Removing forces large re-downloads; relocate with `HF_HOME`.",
        official_method="Set HF_HOME (moves Hugging Face cache) or relocate hub folder",
    ),
    KnowledgeCard(
        card_id="cache-cargo-registry",
        rule_id="cache-cargo-registry",
        title="Rust Cargo Registry Cache (safe with a catch)",
        keywords="cargo rust CARGO_HOME registry cache crates",
        summary="Downloaded crate archives under `.cargo\\registry\\cache`.",
        catch=(
            "Crates must be re-downloaded on next build; move all of `.cargo` with `CARGO_HOME`."
        ),
        official_method="Set CARGO_HOME (moves all of .cargo) or clear registry cache",
    ),
    KnowledgeCard(
        card_id="cache-gradle",
        rule_id="cache-gradle",
        title="Gradle Dependency Cache (safe with a catch)",
        keywords="gradle GRADLE_USER_HOME java android caches",
        summary="Gradle dependency and wrapper caches under `.gradle\\caches`.",
        catch="Deleting forces re-downloading Java/Android dependencies on the next build.",
        official_method="Set GRADLE_USER_HOME environment variable",
    ),
    KnowledgeCard(
        card_id="dev-node-modules",
        rule_id="dev-node-modules",
        title="Node.js node_modules Directory (safe with a catch)",
        keywords="node_modules npm pnpm yarn javascript dependencies",
        summary="Project-local `node_modules` dependency directory.",
        catch=(
            "Breaks running the local project until dependencies are reinstalled from the lockfile."
        ),
        official_method="Delete and restore with npm/pnpm/yarn install",
    ),
    KnowledgeCard(
        card_id="dev-dot-venv",
        rule_id="dev-dot-venv",
        title="Python .venv Virtual Environment (safe with a catch)",
        keywords=".venv venv python virtual environment",
        summary="Project-local Python `.venv` environment directory.",
        catch="Any local editable installs or unpinned packages must be recreated after removal.",
        official_method="Delete and recreate Python virtual environment",
    ),
    KnowledgeCard(
        card_id="dev-cargo-target",
        rule_id="dev-cargo-target",
        title="Rust Cargo target Directory (safe with a catch)",
        keywords="target Cargo.toml cargo clean rust build artifacts",
        summary="Compiled Rust build artifacts in a `target` directory next to `Cargo.toml`.",
        catch="Next `cargo build` or `cargo test` will perform a full recompile.",
        official_method="cargo clean",
    ),
    KnowledgeCard(
        card_id="concept-risk-labels",
        rule_id=None,
        title="Offload's Five Deterministic Risk Labels",
        keywords=(
            "risk labels usually safe to remove safe with a catch official method "
            "do not touch unknown"
        ),
        summary=(
            "Every scanned item receives one deterministic label: `usually safe to remove`, "
            "`safe with a catch`, `remove by the official method`, `do not touch`, or `unknown`."
        ),
        catch="Deterministic rules—never an LLM—assign labels; `unknown` items stay untouched.",
        official_method="Review `offload recommend` output and follow each item's official method.",
    ),
    KnowledgeCard(
        card_id="concept-hard-links",
        rule_id=None,
        title="Hard Links and Unique vs Logical Bytes",
        keywords="hard links hardlink_saved_bytes unique_bytes logical_bytes WinSxS pnpm n_links",
        summary=(
            "Hard links let multiple directory entries share one underlying NTFS file "
            "(`n_links > 1`). `unique_bytes` counts shared data once, whereas `logical_bytes` "
            "sums all references."
        ),
        catch="Removing one hard-linked path frees zero disk space while another link remains.",
        official_method=(
            "Compare `unique_bytes` before assuming a folder will reclaim full `logical_bytes`."
        ),
    ),
    KnowledgeCard(
        card_id="concept-links-junctions",
        rule_id=None,
        title="Junctions and Symlinks (Reparse Points)",
        keywords="junction symlink reparse point mount point traversal loop",
        summary=(
            "NTFS junctions and symlinks redirect paths to another location. Offload skips "
            "traversing into links to avoid double-counting or directory cycles."
        ),
        catch="Never follow a junction or symlink into a deletion, or you may delete the target.",
        official_method=(
            "Inspect link targets explicitly before removing or relocating linked folders."
        ),
    ),
    KnowledgeCard(
        card_id="concept-cloud-placeholders",
        rule_id=None,
        title="Cloud Placeholder Files (OneDrive / Cloud Files)",
        keywords="cloud placeholder OneDrive offline recall_on_open cloud_placeholder_bytes",
        summary=(
            "Cloud-only placeholders appear with a logical size in Explorer but consume minimal "
            "local disk until hydrated (`OFFLINE` / `RECALL_ON_OPEN` / `RECALL_ON_DATA_ACCESS`)."
        ),
        catch=(
            "Opening or scanning file contents can trigger unwanted cloud downloads; Offload "
            "avoids recalling placeholders."
        ),
        official_method=(
            "Use the cloud sync client (e.g. OneDrive 'Free up space') to manage cloud state."
        ),
    ),
)


def build_fts_query(raw_query: str) -> str:
    """Build a safe SQLite FTS5 OR query from untrusted user input.

    Extracts up to 16 alphanumeric/identifier tokens, strips leading/trailing
    punctuation, wraps each token in double quotes, and returns ``""`` when no
    safe tokens exist.
    """
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _TOKEN_RE.finditer(raw_query):
        cleaned = match.group(0).strip("._-").replace('"', "")
        if not cleaned:
            continue
        key = cleaned.lower()
        if key in seen:
            continue
        seen.add(key)
        tokens.append(f'"{cleaned}"')
        if len(tokens) >= _MAX_QUERY_TOKENS:
            break
    return " OR ".join(tokens)


def _row_to_card(row: sqlite3.Row) -> KnowledgeCard:
    return KnowledgeCard(
        card_id=str(row["card_id"]),
        rule_id=str(row["rule_id"]) if row["rule_id"] is not None else None,
        title=str(row["title"]),
        keywords=str(row["keywords"]),
        summary=str(row["summary"]),
        catch=str(row["catch"]),
        official_method=str(row["official_method"]),
    )


class KnowledgeBase:
    """SQLite FTS5 knowledge base seeded idempotently with Offload cards."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_default_cards()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cards (
                    card_id TEXT PRIMARY KEY,
                    rule_id TEXT UNIQUE,
                    title TEXT NOT NULL,
                    keywords TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    catch TEXT NOT NULL,
                    official_method TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS cards_fts USING fts5(
                    card_id,
                    rule_id,
                    title,
                    keywords,
                    summary,
                    catch,
                    official_method,
                    content='cards',
                    content_rowid='rowid',
                    tokenize='porter unicode61'
                )
                """
            )

    def _seed_default_cards(self) -> None:
        rows = [
            (
                card.card_id,
                card.rule_id,
                card.title,
                card.keywords,
                card.summary,
                card.catch,
                card.official_method,
            )
            for card in DEFAULT_CARDS
        ]
        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO cards (
                    card_id, rule_id, title, keywords, summary, catch, official_method
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(card_id) DO UPDATE SET
                    rule_id = excluded.rule_id,
                    title = excluded.title,
                    keywords = excluded.keywords,
                    summary = excluded.summary,
                    catch = excluded.catch,
                    official_method = excluded.official_method
                """,
                rows,
            )
            self._conn.execute("INSERT INTO cards_fts(cards_fts) VALUES('rebuild')")

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def get_by_rule_id(self, rule_id: str) -> KnowledgeCard | None:
        """Return the card matching ``rule_id``, or ``None`` if absent."""
        row = self._conn.execute(
            """
            SELECT card_id, rule_id, title, keywords, summary, catch, official_method
            FROM cards
            WHERE rule_id = ?
            """,
            (rule_id,),
        ).fetchone()
        return _row_to_card(row) if row is not None else None

    def all_cards(self) -> list[KnowledgeCard]:
        """Return all knowledge cards ordered by insertion order."""
        rows = self._conn.execute(
            """
            SELECT card_id, rule_id, title, keywords, summary, catch, official_method
            FROM cards
            ORDER BY rowid
            """
        ).fetchall()
        return [_row_to_card(row) for row in rows]

    def search(self, query: str, limit: int = 5) -> list[KnowledgeCard]:
        """Search cards via FTS5 BM25 ranking using sanitized query tokens."""
        fts_query = build_fts_query(query)
        if not fts_query:
            return []
        clamped_limit = min(max(1, limit), 100)
        rows = self._conn.execute(
            """
            SELECT
                c.card_id, c.rule_id, c.title, c.keywords, c.summary, c.catch, c.official_method
            FROM cards_fts
            JOIN cards AS c ON c.rowid = cards_fts.rowid
            WHERE cards_fts MATCH ?
            ORDER BY bm25(cards_fts), c.card_id
            LIMIT ?
            """,
            (fts_query, clamped_limit),
        ).fetchall()
        return [_row_to_card(row) for row in rows]
