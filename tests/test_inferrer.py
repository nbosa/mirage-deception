from mirage.inferrer import PathError, canonical_path, infer
from mirage.theme import load_theme


def test_canonical_path_normalizes_and_rejects_escape():
    assert canonical_path("/~/.aws/credentials") == "/.aws/credentials"
    assert canonical_path("/%7E/.aws/credentials") == "/.aws/credentials"
    assert canonical_path("/backup/") == "/backup/"
    assert canonical_path("/a/./b") == "/a/b"
    try:
        canonical_path("/../etc/passwd")
    except PathError:
        pass
    else:
        raise AssertionError("traversal was accepted")


def test_theme_chain_and_generic_probes():
    theme = load_theme()
    dump = infer("/backup/db.sql.gz", theme)
    assert dump.goal == "chain.dump"
    assert dump.kind == "sql_dump"
    export = infer("/api/v1/users/export", theme)
    assert export.goal == "chain.users_export"
    aws = infer("/.aws/credentials", theme)
    assert aws.goal == "credential.aws"
    assert "/.aws/config" in aws.siblings
    assert infer("/var/backup/db.sql.gz", theme).goal == "data.sqldump"
    assert infer("/id_rsa", theme).kind == "ssh_key"
    assert infer("/.git/config", theme).goal == "source.git"
    assert infer("/no-such-path", theme).goal == "recon.unknown"
    sha = infer("/backup/db.sql.gz.sha256", theme)
    assert sha.kind == "checksum"
    assert sha.primary_kind == "sql_dump"


def test_trailing_slash_on_checksum_is_not_the_file():
    theme = load_theme()
    assert infer("/backup/db.sql.gz.sha256", theme).kind == "checksum"
    assert infer("/backup/db.sql.gz.sha256/", theme).goal == "recon.unknown"
