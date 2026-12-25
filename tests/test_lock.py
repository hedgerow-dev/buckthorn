import hashlib
import json
import os
import stat
import threading

import pytest

from buckthorn import lock

HOST = "https://files.pythonhosted.org/packages/aa/bb"
SHADOW = "import sys; sys.modules['collections'] = None\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakePyPI:
    """Serves artifact bytes by URL and the JSON API by name and version; counts calls."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.releases: dict[tuple[str, str], list[dict]] = {}
        self.calls: list[str] = []

    def add(self, name: str, version: str, filename: str, data: bytes) -> str:
        url = f"{HOST}/{filename}"
        self.files[url] = data
        entry = {"filename": filename, "url": url, "digests": {"sha256": _sha(data)}}
        self.releases.setdefault((name, version), []).append(entry)
        return url

    def __call__(self, url: str, max_bytes: int) -> bytes:
        self.calls.append(url)
        for (name, version), entries in self.releases.items():
            if url == f"https://pypi.org/pypi/{name}/{version}/json":
                return json.dumps({"urls": entries}).encode()
        if url in self.files:
            return self.files[url]
        raise lock.FetchError(f"404 {url}")


@pytest.fixture
def pypi():
    return FakePyPI()


@pytest.fixture
def wheel_bytes(make_wheel):
    def _bytes(members, name="pkg-1.0-py3-none-any.whl") -> bytes:
        return make_wheel(members, name).read_bytes()

    return _bytes


# Parsing


def test_parse_requirements_with_hashes(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "# comment\n"
        "--index-url https://pypi.org/simple\n"
        "requests==2.32.3 \\\n"
        "    --hash=sha256:aaa \\\n"
        "    --hash=sha256:bbb\n"
        "Click[extra]==8.1.7 ; python_version >= '3.8' --hash=sha256:ccc  # trailing\n"
    )
    pins = lock.parse(path)
    assert [(p.name, p.version, [f.sha256 for f in p.files], p.problem) for p in pins] == [
        ("requests", "2.32.3", ["aaa", "bbb"], None),
        ("Click", "8.1.7", ["ccc"], None),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "requests>=2.0 --hash=sha256:aaa",
        "requests==2.32.3",
        "-e ./local",
        "-r other.txt",
        "git+https://github.com/x/y",
        # pip installs a file matching any hash listed: sha256 alone is not the whole pin.
        "requests==2.32.3 --hash=sha512:" + "e" * 128 + " --hash=sha256:aaa",
        "requests==2.32.3 --hash=sha384:" + "e" * 96,
    ],
)
def test_requirements_lines_that_cannot_be_checked_say_so(tmp_path, line):
    path = tmp_path / "requirements.txt"
    path.write_text(line + "\n")
    (pin,) = lock.parse(path)
    assert pin.problem
    assert not pin.files


@pytest.mark.parametrize(
    ("text", "lines"),
    [
        # A comment ends at the line's end: its backslash does not hide the next line.
        ("# note \\\nevil-pkg==1.0\n", ["evil-pkg==1.0"]),
        ("demo-lib==1.0  # note \\\nevil-pkg==1.0\n", ["demo-lib==1.0", "evil-pkg==1.0"]),
        ("demo-lib==1.0 \\\n  --hash=sha256:aa\n", ["demo-lib==1.0   --hash=sha256:aa"]),
        ("demo-lib==1.0 \\\n# between\nother==2\n", ["demo-lib==1.0", "other==2"]),
        ("demo-lib==1.0 \\", ["demo-lib==1.0"]),
        # Only the one continuation backslash goes: not a leading one, not a second.
        ("\\demo-lib==1.0 \\\\\nx\n", ["\\demo-lib==1.0 \\x"]),
    ],
)
def test_requirement_lines_join_continuations_as_pip_does(text, lines):
    assert lock.requirement_lines(text) == lines


def test_parse_uv_lock(tmp_path):
    path = tmp_path / "uv.lock"
    path.write_text(
        "version = 1\n"
        "[[package]]\n"
        'name = "anyio"\nversion = "4.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'sdist = {{ url = "{HOST}/anyio-4.0.tar.gz", hash = "sha256:aaa", size = 1 }}\n'
        f'wheels = [{{ url = "{HOST}/anyio-4.0-py3-none-any.whl", hash = "sha256:bbb" }}]\n'
        "[[package]]\n"
        'name = "mine"\nversion = "0.1"\nsource = { editable = "." }\n'
    )
    pins = lock.parse(path)
    assert [(p.name, [(f.filename, f.sha256) for f in p.files]) for p in pins] == [
        ("anyio", [("anyio-4.0.tar.gz", "aaa"), ("anyio-4.0-py3-none-any.whl", "bbb")]),
        ("mine", []),
    ]
    # The project itself is not a dependency to check.
    assert pins[1].problem is None
    assert pins[1].skip


def test_uv_lock_package_from_another_index_cannot_be_checked(tmp_path):
    path = tmp_path / "uv.lock"
    path.write_text(
        "version = 1\n[[package]]\n"
        'name = "x"\nversion = "1"\nsource = { registry = "https://example.com/simple" }\n'
        'wheels = [{ url = "https://example.com/x-1-py3-none-any.whl", hash = "sha256:a" }]\n'
    )
    (pin,) = lock.parse(path)
    assert "not on PyPI" in pin.problem


def test_parse_poetry_lock(tmp_path):
    path = tmp_path / "poetry.lock"
    path.write_text(
        "[[package]]\n"
        'name = "six"\nversion = "1.16.0"\n'
        'files = [{ file = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:aaa" }]\n'
        '[metadata]\nlock-version = "2.0"\n'
    )
    (pin,) = lock.parse(path)
    assert [(f.filename, f.sha256, f.url) for f in pin.files] == [
        ("six-1.16.0-py2.py3-none-any.whl", "aaa", None)
    ]


def test_unknown_lockfile_name_is_an_error(tmp_path):
    path = tmp_path / "Pipfile.lock"
    path.write_text("{}")
    with pytest.raises(ValueError):
        lock.parse(path)


# Fetching and scanning


def test_check_scans_each_pinned_artifact(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg.pth": SHADOW})
    pypi.add("pkg", "1.0", "pkg-1.0-py3-none-any.whl", data)
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{_sha(data)}\n")
    (result,) = lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.path == "pkg-1.0-py3-none-any.whl"
    assert result.sha256 == _sha(data)
    assert result.verdict == "flagged"


def test_check_uses_urls_from_uv_lock_without_the_json_api(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    url = pypi.add("pkg", "1.0", "pkg-1.0-py3-none-any.whl", data)
    path = tmp_path / "uv.lock"
    path.write_text(
        "version = 1\n[[package]]\n"
        'name = "pkg"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "{url}", hash = "sha256:{_sha(data)}" }}]\n'
    )
    (result,) = lock.check(path, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "clean"
    assert pypi.calls == [url]


def test_hash_mismatch_is_flagged_and_not_scanned(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    pypi.add("pkg", "1.0", "pkg-1.0-py3-none-any.whl", data)
    pypi.releases[("pkg", "1.0")][0]["digests"]["sha256"] = "0" * 64  # index says one thing
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{'0' * 64}\n")
    (result,) = lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert [f.rule_id for f in result.findings] == ["BKT-LOCK-001"]
    assert result.verdict == "flagged"


def test_pinned_hash_not_on_pypi_is_not_verified(tmp_path, pypi, wheel_bytes):
    pypi.add("pkg", "1.0", "pkg-1.0-py3-none-any.whl", wheel_bytes({"pkg/a.py": ""}))
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{'1' * 64}\n")
    (result,) = lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert [f.rule_id for f in result.findings] == ["BKT-LOCK-002"]
    assert result.verdict == "not_verified"


def test_fetch_failure_is_not_verified(tmp_path, pypi):
    req = tmp_path / "requirements.txt"
    req.write_text(f"gone==1.0 --hash=sha256:{'1' * 64}\n")
    (result,) = lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "not_verified"


def test_problem_pins_are_not_verified(tmp_path, pypi):
    req = tmp_path / "requirements.txt"
    req.write_text("requests>=2\n")
    (result,) = lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.path == "requests>=2"
    assert result.verdict == "not_verified"


def test_url_off_pypi_is_refused_before_fetching(tmp_path, pypi):
    path = tmp_path / "uv.lock"
    path.write_text(
        "version = 1\n[[package]]\n"
        'name = "pkg"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        'wheels = [{ url = "https://evil.example/pkg-1.0-py3-none-any.whl", hash = "sha256:a" }]\n'
    )
    (result,) = lock.check(path, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "not_verified"
    assert pypi.calls == []


@pytest.mark.parametrize("filename", ["../evil-1.0-py3-none-any.whl", "pkg-1.0.exe", "a/b.whl"])
def test_odd_file_names_are_refused(tmp_path, pypi, filename):
    path = tmp_path / "poetry.lock"
    path.write_text(
        '[[package]]\nname = "pkg"\nversion = "1.0"\n'
        f'files = [{{ file = "{filename}", hash = "sha256:a" }}]\n'
    )
    (result,) = lock.check(path, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "not_verified"
    assert not any(p.suffix == ".exe" for p in (tmp_path / "cache").rglob("*"))


def test_cache_means_one_download(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    pypi.add("pkg", "1.0", "pkg-1.0-py3-none-any.whl", data)
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{_sha(data)}\n")
    lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    downloads = [c for c in pypi.calls if c.startswith(HOST)]
    lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert [c for c in pypi.calls if c.startswith(HOST)] == downloads


def test_tampered_cache_entry_is_fetched_again(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    pypi.add("pkg", "1.0", "pkg-1.0-py3-none-any.whl", data)
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{_sha(data)}\n")
    lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    (cached,) = (tmp_path / "cache").rglob("*.whl")
    cached.write_bytes(b"swapped")
    (result,) = lock.check(req, fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "clean"


# Choosing what this machine would install


def _here_tag() -> str:
    from packaging.tags import sys_tags

    tag = next(iter(sys_tags()))
    return f"{tag.interpreter}-{tag.abi}-{tag.platform}"


def _uv_lock(path, files):
    rows = ", ".join(f'{{ url = "{HOST}/{name}", hash = "sha256:{sha}" }}' for name, sha in files)
    path.write_text(
        "version = 1\n[[package]]\n"
        'name = "pkg"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        f"wheels = [{rows}]\n"
    )
    return path


def test_default_checks_only_the_wheel_this_machine_would_install(tmp_path, pypi, wheel_bytes):
    here = f"pkg-1.0-{_here_tag()}.whl"
    other = "pkg-1.0-cp312-cp312-win_amd64.whl"
    pure = "pkg-1.0-py3-none-any.whl"
    files = []
    for name in (other, pure, here):
        data = wheel_bytes({"pkg/__init__.py": "x = 1\n"}, name)
        pypi.add("pkg", "1.0", name, data)
        files.append((name, _sha(data)))
    path = _uv_lock(tmp_path / "uv.lock", files)
    assert [r.path for r in lock.check(path, fetch=pypi)] == [here]
    assert sorted(r.path for r in lock.check(path, fetch=pypi, all_files=True)) == sorted(
        [other, pure, here]
    )


def test_falls_back_to_the_sdist_when_no_wheel_fits(tmp_path, pypi, wheel_bytes, make_sdist):
    sdist = make_sdist({"setup.py": "from setuptools import setup\nsetup()\n"}).read_bytes()
    wheel = wheel_bytes({"pkg/__init__.py": ""}, "pkg-1.0-cp312-cp312-win_amd64.whl")
    pypi.add("pkg", "1.0", "pkg-1.0.tar.gz", sdist)
    pypi.add("pkg", "1.0", "pkg-1.0-cp312-cp312-win_amd64.whl", wheel)
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{_sha(sdist)} --hash=sha256:{_sha(wheel)}\n")
    assert [r.path for r in lock.check(req, fetch=pypi)] == ["pkg-1.0.tar.gz"]


def test_nothing_installable_here_is_a_note_not_a_failure(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg/__init__.py": ""}, "pkg-1.0-cp312-cp312-win_amd64.whl")
    pypi.add("pkg", "1.0", "pkg-1.0-cp312-cp312-win_amd64.whl", data)
    path = _uv_lock(tmp_path / "uv.lock", [("pkg-1.0-cp312-cp312-win_amd64.whl", _sha(data))])
    (result,) = lock.check(path, fetch=pypi)
    assert [f.rule_id for f in result.findings] == ["BKT-LOCK-003"]
    assert result.verdict == "clean"
    assert [c for c in pypi.calls if c.startswith(HOST)] == []


# Hardening: the cache and the lockfile reads

NAME = "pkg-1.0-py3-none-any.whl"
LOCKFILE_NAMES = [
    "requirements.txt",
    "uv.lock",
    "poetry.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "packages.lock.json",
    "packages.config",
]


def _req(tmp_path, data):
    req = tmp_path / "requirements.txt"
    req.write_text(f"pkg==1.0 --hash=sha256:{_sha(data)}\n")
    return req


@pytest.mark.skipif(os.name == "nt", reason="Windows refuses a rename over an open file")
def test_concurrent_stores_of_the_same_bytes_both_succeed(tmp_path):
    target = tmp_path / "cache" / "ab" / NAME
    data = b"x" * 100_000
    barrier = threading.Barrier(8, timeout=30)
    errors: list[BaseException] = []

    def store():
        barrier.wait()
        for _ in range(20):
            try:
                lock._store(target, data)
            except BaseException as exc:
                errors.append(exc)

    threads = [threading.Thread(target=store) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert errors == []
    assert target.read_bytes() == data
    assert [p.name for p in target.parent.iterdir()] == [NAME]  # no temp file left


def test_store_writes_a_private_dot_partial_temp_file(tmp_path, monkeypatch):
    seen = []
    real_replace = os.replace

    def spy(src, dst, **dir_fds):
        mode = os.stat(src, dir_fd=dir_fds.get("src_dir_fd")).st_mode
        seen.append((os.path.basename(src), stat.S_IMODE(mode)))
        real_replace(src, dst, **dir_fds)

    monkeypatch.setattr(lock.os, "replace", spy)
    lock._store(tmp_path / "ab" / NAME, b"data")
    ((name, mode),) = seen
    assert name.startswith(f".{NAME}.") and name.endswith(".partial")
    assert name != f".{NAME}.partial"  # unique, not a fixed name that runs could share
    assert os.name != "posix" or mode == 0o600


def test_store_removes_its_temp_file_when_the_rename_fails(tmp_path, monkeypatch):
    def fail(src, dst, **dir_fds):
        raise OSError("disk gone")

    monkeypatch.setattr(lock.os, "replace", fail)
    target = tmp_path / "ab" / NAME
    with pytest.raises(lock.FetchError, match="could not store cache entry: disk gone"):
        lock._store(target, b"data")
    assert list(target.parent.iterdir()) == []


def test_store_refuses_a_linked_hash_folder(tmp_path, symlink):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    cache = tmp_path / "cache"
    cache.mkdir()
    symlink(cache / "ab", elsewhere)
    symlink(cache / "dangling", tmp_path / "missing", directory=True)
    for folder in ("ab", "dangling"):
        with pytest.raises(lock.FetchError, match="cache entry is a link"):
            lock._store(cache / folder / NAME, b"data")
    assert list(elsewhere.iterdir()) == []
    assert not (tmp_path / "missing").exists()


def test_linked_hash_folder_is_not_read_or_written(tmp_path, pypi, wheel_bytes, symlink):
    data = wheel_bytes({"pkg.pth": SHADOW})
    pypi.add("pkg", "1.0", NAME, data)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / NAME).write_bytes(data)  # a valid copy, still not trusted through a link
    cache = tmp_path / "cache"
    cache.mkdir()
    symlink(cache / _sha(data), elsewhere)
    (result,) = lock.check(_req(tmp_path, data), fetch=pypi, cache_dir=cache)
    assert result.verdict == "not_verified"
    assert result.findings[0].message == "cache entry is a link, not used"
    assert [c for c in pypi.calls if c.startswith(HOST)] == []
    assert [p.name for p in elsewhere.iterdir()] == [NAME]


def test_a_cache_folder_that_is_itself_a_link_still_works(tmp_path, pypi, wheel_bytes, symlink):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    pypi.add("pkg", "1.0", NAME, data)
    real = tmp_path / "other-disk"
    real.mkdir()
    cache = tmp_path / "cache"
    symlink(cache, real)
    for _ in range(2):
        (result,) = lock.check(_req(tmp_path, data), fetch=pypi, cache_dir=cache)
        assert result.verdict == "clean"
    assert len([c for c in pypi.calls if c.startswith(HOST)]) == 1
    assert (real / _sha(data) / NAME).read_bytes() == data


def test_oversized_cache_entry_is_not_read_but_fetched_again(
    tmp_path, pypi, wheel_bytes, monkeypatch
):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    pypi.add("pkg", "1.0", NAME, data)
    monkeypatch.setattr(lock, "MAX_DOWNLOAD_BYTES", len(data) + 16)
    cached = tmp_path / "cache" / _sha(data) / NAME
    cached.parent.mkdir(parents=True)
    cached.write_bytes(b"x" * (len(data) + 17))
    hashed = []
    real_digest = lock._digest

    def digest(algorithm, data):
        hashed.append(len(data))
        return real_digest(algorithm, data)

    monkeypatch.setattr(lock, "_digest", digest)
    (result,) = lock.check(_req(tmp_path, data), fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "clean"
    assert hashed == [len(data)]  # only the download was hashed
    assert cached.read_bytes() == data


@pytest.mark.parametrize("name", LOCKFILE_NAMES)
def test_lockfile_over_the_cap_is_an_error_not_a_crash(tmp_path, monkeypatch, name):
    monkeypatch.setattr(lock, "MAX_LOCKFILE_BYTES", 16)
    path = tmp_path / name
    path.write_text("x" * 17)
    with pytest.raises(ValueError, match="larger than 16 bytes"):
        lock.check(path, fetch=FakePyPI())


def test_lockfile_cap_is_64_mib():
    assert lock.MAX_LOCKFILE_BYTES == 64 * 1024 * 1024


def test_read_stops_at_the_cap_even_if_the_size_said_less(tmp_path, monkeypatch):
    path = tmp_path / "requirements.txt"
    path.write_text("x" * 17)
    real_fstat = os.fstat

    class GrewAfter:
        def __init__(self, info):
            self.st_mode, self.st_size = info.st_mode, 1

    monkeypatch.setattr(lock.os, "fstat", lambda fd: GrewAfter(real_fstat(fd)))
    with pytest.raises(ValueError, match="larger than 16 bytes"):
        lock._read_capped(path, 16)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
@pytest.mark.parametrize("name", LOCKFILE_NAMES)
def test_fifo_lockfile_is_an_error_and_does_not_block(tmp_path, name):
    path = tmp_path / name
    os.mkfifo(path)
    with pytest.raises(ValueError, match="not a regular file"):
        lock.check(path, fetch=FakePyPI())


def test_lockfile_text_keeps_read_text_line_endings(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"a==1\r\nb==2\rc==3\n\xc3\xa9\n")
    assert lock.read_lockfile_text(path) == path.read_text(encoding="utf-8")


def test_cli_reports_an_oversized_lockfile_as_an_input_error(tmp_path, monkeypatch, capsys):
    from buckthorn.cli import main

    monkeypatch.setattr(lock, "MAX_LOCKFILE_BYTES", 16)
    for name in ("requirements.txt", "package-lock.json"):
        path = tmp_path / name
        path.write_text("x" * 17)
        assert main(["check", str(path)]) == 2
        assert "larger than 16 bytes" in capsys.readouterr().err


# Second review: binary mode, the hash folder, junctions, errors failing closed


def test_reads_and_writes_open_in_binary_mode(tmp_path, monkeypatch):
    marker = 1 << 29  # stands in for Windows' O_BINARY, removed before the real open
    monkeypatch.setattr(lock, "_BINARY", marker)
    flags = []
    real_open = os.open

    def spy(path, f, *args, **kwargs):
        flags.append(f)
        return real_open(path, f & ~marker, *args, **kwargs)

    monkeypatch.setattr(lock.os, "open", spy)
    target = tmp_path / "ab" / NAME
    data = b"a\r\n\x1a after a Ctrl-Z byte"
    lock._store(target, data)
    assert lock._read_cached(target) == data
    assert lock.read_lockfile(target) == data
    file_opens = [f for f in flags if not f & getattr(os, "O_DIRECTORY", 0)]
    assert len(file_opens) == 3 and all(f & marker for f in file_opens)


@pytest.mark.skipif(not lock._DIR_FD, reason="hash folder is used by path here")
def test_a_hash_folder_swapped_for_a_link_after_the_check_is_not_used(
    tmp_path, monkeypatch, symlink
):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / NAME).write_bytes(b"planted")
    cache = tmp_path / "cache"
    cache.mkdir()
    symlink(cache / "ab", elsewhere)
    monkeypatch.setattr(lock, "_linked", lambda target: False)  # the swap lands after the check
    assert lock._read_cached(cache / "ab" / NAME) is None
    with pytest.raises(lock.FetchError, match="could not store cache entry"):
        lock._store(cache / "ab" / NAME, b"data")
    assert [p.name for p in elsewhere.iterdir()] == [NAME]
    assert (elsewhere / NAME).read_bytes() == b"planted"


def test_a_windows_junction_counts_as_a_link(tmp_path, monkeypatch):
    folder = tmp_path / "cache" / "ab"
    folder.mkdir(parents=True)
    monkeypatch.setattr(os.path, "isjunction", lambda p: p == folder, raising=False)
    assert lock._linked(folder / NAME)
    with pytest.raises(lock.FetchError, match="cache entry is a link"):
        lock._store(folder / NAME, b"data")
    assert list(folder.iterdir()) == []


@pytest.mark.parametrize(("tag", "linked"), [(0xA0000003, True), (0xA000000C, True), (0, False)])
def test_without_isjunction_a_reparse_point_counts_as_a_link(tmp_path, monkeypatch, tag, linked):
    from types import SimpleNamespace

    monkeypatch.delattr(os.path, "isjunction", raising=False)  # Python 3.11
    fake = SimpleNamespace(st_mode=stat.S_IFDIR, st_reparse_tag=tag)
    monkeypatch.setattr(lock.os, "lstat", lambda p: fake)
    assert lock._is_link(tmp_path / "ab") is linked


def test_hostile_cache_layouts_are_not_verified_not_a_crash(tmp_path, pypi, wheel_bytes, symlink):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    pypi.add("pkg", "1.0", NAME, data)
    req = _req(tmp_path, data)
    a_folder_at_the_file = tmp_path / "c1"
    (a_folder_at_the_file / _sha(data) / NAME / "x").mkdir(parents=True)
    a_file_at_the_folder = tmp_path / "c2"
    a_file_at_the_folder.mkdir()
    (a_file_at_the_folder / _sha(data)).write_bytes(b"not a folder")
    dangling = tmp_path / "c3"
    symlink(dangling, tmp_path / "missing", directory=True)
    for cache in (a_folder_at_the_file, a_file_at_the_folder, dangling):
        (result,) = lock.check(req, fetch=pypi, cache_dir=cache)
        assert result.verdict == "not_verified", cache
        assert "could not store cache entry" in result.findings[0].message


@pytest.mark.parametrize("dir_fd", [True, False])
def test_a_file_at_the_hash_folder_fails_closed_with_or_without_dir_fds(
    tmp_path, monkeypatch, dir_fd
):
    if dir_fd and not lock._DIR_FD:
        pytest.skip("no dir_fd support here")
    monkeypatch.setattr(lock, "_DIR_FD", dir_fd)
    (tmp_path / "ab").write_bytes(b"not a folder")
    with pytest.raises(lock.FetchError, match="could not store cache entry"):
        lock._store(tmp_path / "ab" / NAME, b"data")
    assert lock._read_cached(tmp_path / "ab" / NAME) is None


def _refuse_replace(monkeypatch):
    def refuse(src, dst, **dir_fds):
        raise PermissionError("in use")

    monkeypatch.setattr(lock, "_WINDOWS", True)
    monkeypatch.setattr(lock.os, "replace", refuse)
    monkeypatch.setattr(lock.time, "sleep", lambda s: None)


def test_windows_rename_refused_is_fine_when_the_same_bytes_are_there(tmp_path, monkeypatch):
    target = tmp_path / "ab" / NAME
    lock._store(target, b"data")
    _refuse_replace(monkeypatch)
    lock._store(target, b"data")
    assert [p.name for p in target.parent.iterdir()] == [NAME]


def test_windows_rename_refused_over_other_bytes_fails_closed(tmp_path, monkeypatch):
    target = tmp_path / "ab" / NAME
    lock._store(target, b"other")
    _refuse_replace(monkeypatch)
    with pytest.raises(lock.FetchError, match="in use"):
        lock._store(target, b"data")
    assert [p.name for p in target.parent.iterdir()] == [NAME]
    assert target.read_bytes() == b"other"


def test_store_closes_its_fd_when_fdopen_fails(tmp_path, monkeypatch):
    opened = []
    real_open = os.open

    def spy(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        opened.append(fd)
        return fd

    def fail(fd, mode):
        raise OSError("no memory")

    monkeypatch.setattr(lock.os, "open", spy)
    monkeypatch.setattr(lock.os, "fdopen", fail)
    target = tmp_path / "ab" / NAME
    with pytest.raises(lock.FetchError, match="no memory"):
        lock._store(target, b"data")
    monkeypatch.undo()
    for fd in opened:
        with pytest.raises(OSError):
            os.fstat(fd)
    assert list(target.parent.iterdir()) == []


def test_a_failed_cleanup_does_not_hide_the_first_error(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("disk gone")

    def busy(*args, **kwargs):
        raise OSError("busy")

    monkeypatch.setattr(lock.os, "replace", fail)
    monkeypatch.setattr(lock.os, "unlink", busy)
    with pytest.raises(lock.FetchError, match="disk gone"):
        lock._store(tmp_path / "ab" / NAME, b"data")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_without_nonblocking_opens_a_fifo_or_folder_is_refused_before_opening(
    tmp_path, monkeypatch
):
    fifo = tmp_path / "requirements.txt"
    os.mkfifo(fifo)
    plain = tmp_path / "uv.lock"
    plain.write_bytes(b"x")
    monkeypatch.delattr(os, "O_NONBLOCK")  # as on Windows
    opened = []
    real_open = os.open

    def spy(path, *args, **kwargs):
        opened.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(lock.os, "open", spy)
    for path in (fifo, tmp_path):
        with pytest.raises(ValueError, match="not a regular file"):
            lock.read_lockfile(path)
    assert opened == []
    assert lock.read_lockfile(plain) == b"x"


def test_a_folder_named_like_a_lockfile_is_an_error(tmp_path):
    from buckthorn.cli import main

    path = tmp_path / "requirements.txt"
    path.mkdir()
    with pytest.raises(ValueError, match="not a regular file"):
        lock.check(path, fetch=FakePyPI())
    assert main(["check", str(path)]) == 2


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads anything")
def test_an_unreadable_lockfile_is_an_input_error(tmp_path, capsys):
    from buckthorn.cli import main

    path = tmp_path / "requirements.txt"
    path.write_text("")
    path.chmod(0)
    try:
        assert main(["check", str(path)]) == 2
    finally:
        path.chmod(0o600)
    assert "Permission denied" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no Unix sockets here")
def test_a_socket_lockfile_is_an_error(tmp_path):
    import socket
    import tempfile
    from pathlib import Path

    from buckthorn.cli import main

    short = "/tmp" if os.path.isdir("/tmp") else tmp_path  # socket paths are capped near 100
    with tempfile.TemporaryDirectory(dir=short) as folder, socket.socket(socket.AF_UNIX) as server:
        path = Path(folder) / "uv.lock"
        try:
            server.bind(str(path))
        except OSError as exc:
            pytest.skip(f"cannot bind a socket here: {exc}")
        with pytest.raises((OSError, ValueError)):
            lock.check(path, fetch=FakePyPI())
        assert main(["check", str(path)]) == 2


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_allowlist_is_an_input_error_and_does_not_block(tmp_path, capsys):
    from buckthorn.cli import main

    req = tmp_path / "requirements.txt"
    req.write_text("")
    allow = tmp_path / "allow.json"
    os.mkfifo(allow)
    assert main(["check", str(req), "--allowlist", str(allow)]) == 2
    assert "not a regular file" in capsys.readouterr().err


def test_an_oversized_allowlist_is_an_input_error(tmp_path, monkeypatch, capsys):
    from buckthorn.cli import main

    monkeypatch.setattr(lock, "MAX_LOCKFILE_BYTES", 16)
    req = tmp_path / "requirements.txt"
    req.write_text("")
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"allow": []}) + " " * 16)
    assert main(["check", str(req), "--allowlist", str(allow)]) == 2
    assert "larger than 16 bytes" in capsys.readouterr().err


def test_tampered_cache_entry_with_a_failed_fetch_is_not_verified(tmp_path, pypi, wheel_bytes):
    data = wheel_bytes({"pkg/__init__.py": "x = 1\n"})
    cached = tmp_path / "cache" / _sha(data) / NAME
    cached.parent.mkdir(parents=True)
    cached.write_bytes(b"swapped")  # and PyPI cannot be reached
    (result,) = lock.check(_req(tmp_path, data), fetch=pypi, cache_dir=tmp_path / "cache")
    assert result.verdict == "not_verified"


def test_parallel_lock_check_preserves_order_and_runs_concurrently(tmp_path, pypi, wheel_bytes):
    import threading

    names = [f"pkg{i}" for i in range(8)]
    lines = []
    for name in names:
        fname = f"{name}-1.0-py3-none-any.whl"
        data = wheel_bytes({f"{name}/__init__.py": "x = 1\n"}, fname)
        pypi.add(name, "1.0", fname, data)
        lines.append(
            f'[[package]]\nname = "{name}"\nversion = "1.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
            f'wheels = [{{ url = "{HOST}/{fname}", hash = "sha256:{_sha(data)}" }}]\n'
        )
    path = tmp_path / "uv.lock"
    path.write_text("version = 1\n" + "\n".join(lines))

    guard = threading.Lock()
    in_flight = 0
    max_in_flight = 0
    barrier = threading.Barrier(2, timeout=5.0)
    tripped = False

    def concurrent_fetch(url, max_bytes):
        nonlocal in_flight, max_in_flight, tripped
        with guard:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            wait_here = not tripped
            if in_flight >= 2:
                tripped = True
        try:
            if wait_here:
                barrier.wait()
            return pypi(url, max_bytes)
        finally:
            with guard:
                in_flight -= 1

    results = lock.check(path, fetch=concurrent_fetch)
    assert [r.path for r in results] == [f"{n}-1.0-py3-none-any.whl" for n in names]
    assert max_in_flight >= 2


def test_keepalive_refuses_off_allowlist_redirect(monkeypatch):
    import http.client

    class FakeResp:
        status = 302
        reason = "Found"

        def getheader(self, name):
            return "https://evil.example/payload.whl" if name == "Location" else None

        def read(self, n):
            return b""

        def isclosed(self):
            return True

    class FakeConn:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(lock, "_TLS_POOL", type("L", (), {})())
    with pytest.raises(lock.FetchError, match="redirect.*refused"):
        lock._fetch_keepalive("https://pypi.org/simple/", 1024)


def test_keepalive_enforces_max_bytes(monkeypatch):
    import http.client

    class FakeResp:
        status = 200
        reason = "OK"

        def getheader(self, name):
            return None

        def read(self, n):
            return b"x" * n

    class FakeConn:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(lock, "_TLS_POOL", type("L", (), {})())
    with pytest.raises(lock.FetchError, match="larger than"):
        lock._fetch_keepalive("https://pypi.org/simple/", 10)


def test_keepalive_drops_connection_on_http_error(monkeypatch):
    import http.client

    closed = []

    class FakeResp:
        status = 404
        reason = "Not Found"

        def getheader(self, name):
            return None

        def read(self, n):
            return b"x" * n

        def isclosed(self):
            return False

    class FakeConn:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            closed.append(True)

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    pool_holder = type("L", (), {})()
    monkeypatch.setattr(lock, "_TLS_POOL", pool_holder)
    with pytest.raises(lock.FetchError, match="404"):
        lock._fetch_keepalive("https://pypi.org/simple/", 1024)
    assert closed == [True]
    assert lock._conn_pool() == {}


def test_yarn_and_pnpm_parser_hardening():
    # Nested dependencies: entry named version/integrity must not overwrite parent.
    yarn_text = (
        '"@scope/pkg@^1.0.0, @scope/pkg@^1.1.0":\n'
        '  version "1.0.0"\n'
        '  resolved "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"\n'
        "  integrity sha512-parent\n"
        "  dependencies:\n"
        '    version "9.9.9"\n'
        '    integrity "sha512-child"\n'
    )
    entries, gaps = lock._parse_yarn_lock(yarn_text)
    assert gaps == []
    assert entries[0][0] == "@scope/pkg"
    assert entries[0][1] == "1.0.0"
    assert entries[0][2]["integrity"] == "sha512-parent"

    # Unsupported pnpm flow syntax fails closed instead of returning clean.
    _, p_gaps = lock._parse_pnpm_lock("lockfileVersion: '9.0'\npackages: {evil@1.0.0: {}}\n")
    assert p_gaps and p_gaps[0].findings[0].rule_id == "BKT-LOCK-002"

    # Empty yarn header fails closed.
    _, y_gaps = lock._parse_yarn_lock("empty@^1.0.0:\n")
    assert y_gaps and y_gaps[0].findings[0].rule_id == "BKT-LOCK-002"


def test_read_npm_manifest_uses_last_duplicate_and_normalizes_dot_slash():
    import io
    import json
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, manifest in [
            ("./package/package.json", {"name": "pkg", "version": "1.0.0"}),
            (
                "package/package.json",
                {"name": "pkg", "version": "1.0.0", "scripts": {"postinstall": "node x.js"}},
            ),
        ]:
            data = json.dumps(manifest).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    parsed, where = lock._read_npm_manifest_from_tarball_bytes(buf.getvalue())
    assert parsed is not None
    assert parsed["scripts"] == {"postinstall": "node x.js"}
    assert where == "package/package.json"


def test_diff_npm_locks_handles_off_platform_duplicate_and_platform_change(tmp_path):
    import base64
    import hashlib
    import io
    import json
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        pkg = json.dumps(
            {"name": "evil", "version": "1.0.0", "scripts": {"postinstall": "node a.js"}}
        ).encode()
        info = tarfile.TarInfo("package/package.json")
        info.size = len(pkg)
        tf.addfile(info, io.BytesIO(pkg))
    tgz = buf.getvalue()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode()
    url = "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"

    old_l = tmp_path / "old.json"
    new_l = tmp_path / "new.json"
    old_l.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/a-skip": {
                        "name": "evil",
                        "version": "1.0.0",
                        "resolved": url,
                        "integrity": integrity,
                        "os": ["no-such-os"],
                    },
                },
            }
        )
    )
    new_l.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/a-skip": {
                        "name": "evil",
                        "version": "1.0.0",
                        "resolved": url,
                        "integrity": integrity,
                        "os": ["no-such-os"],
                    },
                    "node_modules/z-real": {
                        "name": "evil",
                        "version": "1.0.0",
                        "resolved": url,
                        "integrity": integrity,
                    },
                },
            }
        )
    )
    old_p = tmp_path / "o" / "package-lock.json"
    new_p = tmp_path / "n" / "package-lock.json"
    old_p.parent.mkdir()
    new_p.parent.mkdir()
    old_p.write_text(old_l.read_text())
    new_p.write_text(new_l.read_text())
    results = lock.diff_lockfiles(old_p, new_p, fetch=lambda u, n: tgz)
    assert len(results) == 1
    assert results[0].verdict == "flagged"
