# Copyright (C) 2026 Percona LLC
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""Define tests for the execution-request secret-leaf transforms.

Which leaves are protected is fixed by name, so every case here states the
stored document shape rather than deriving it from a settings annotation.
"""

import json
import logging
from typing import Any

import pytest
from aioresponses import aioresponses

from app.core.encryption import decrypt, is_encrypted
from app.core.requests.remote_api import RemoteAPI
from app.core.security import crypto_timestamp_serializer
from app.tasks.execution_request_secrets import (
    ARGS_LEAF,
    CONFIG_LEAF,
    decrypt_request_leaves,
    DOWNLOAD_REFERENCE_META_KEYS,
    encrypt_request_leaves,
    ENCRYPTED_LEAVES,
    ENCRYPTED_META_KEYS,
    MASKED_ARGS_META_KEY,
    PAYLOAD_LEAF,
    publish_masked_args,
    redact_request_leaves,
    redact_request_leaves_for_log,
    REDACTED_LEAF,
    reencrypt_request_leaves,
    TASKS_CLIENT_LOG_POLICY,
    WITHHELD_ARGS_PLACEHOLDER,
    withheld_download_values,
    WITHHELD_PLACEHOLDER,
    withhold_download_reference,
    withhold_quoted_values,
)
from tests.app.encryption_fixtures import FERNET_SHAPED_PLAINTEXT, foreign_token
from tests.app.tasks.conftest import (
    EXECUTION_REQUEST_ARGS,
    EXECUTION_REQUEST_CONFIG,
    EXECUTION_REQUEST_MASKED_ARGS,
    EXECUTION_REQUEST_PAYLOAD,
    request_document,
)


class TestEncryptRequestLeaves:
    """Cover the unconditional write-path transform."""

    def test_encrypts_every_protected_leaf(self):
        """Assert each protected leaf becomes ciphertext of its JSON encoding."""
        stored = encrypt_request_leaves(request_document())

        for leaf in (
            stored["meta"]["args"],
            stored["meta"]["config"],
            stored["payload"],
        ):
            assert is_encrypted(leaf)
        assert decrypt(stored["meta"]["args"]) == json.dumps(EXECUTION_REQUEST_ARGS)
        assert decrypt(stored["meta"]["config"]) == json.dumps(EXECUTION_REQUEST_CONFIG)
        assert decrypt(stored["payload"]) == json.dumps(EXECUTION_REQUEST_PAYLOAD)

    def test_no_credential_survives_in_the_serialised_document(self):
        """Assert the stored JSON carries no plaintext credential anywhere.

        The per-leaf assertions above each name a path, so together they only
        prove the paths they spell. This one holds over the whole document, and
        it is what catches a leaf that is encrypted at its own site while a copy
        of the same secret stays in the clear elsewhere in the request.
        """
        secret = "hunter2"
        assert secret in json.dumps(request_document()), (
            "the fixture must carry the secret before encryption, or the "
            "absence asserted below proves nothing"
        )

        serialised = json.dumps(encrypt_request_leaves(request_document()))

        assert secret not in serialised
        assert "run-python" in serialised

    def test_encrypted_meta_keys_covers_every_meta_leaf(self):
        """Assert the SQL exclusion set names the top-level key of each meta leaf.

        A ``meta`` leaf added to the inventory becomes ciphertext in the column,
        so any SQL predicate over that key silently stops matching unless it is
        skipped. Asserted as a property of the inventory rather than by restating
        the expression, so a derivation that stops covering a leaf fails here
        instead of agreeing with itself.
        """
        meta_leaves = [leaf for leaf in ENCRYPTED_LEAVES if leaf.startswith("meta.")]
        assert meta_leaves, "the inventory must carry at least one meta leaf"
        assert len(ENCRYPTED_META_KEYS) == len(meta_leaves)
        for leaf, key in zip(meta_leaves, ENCRYPTED_META_KEYS, strict=True):
            assert leaf.split(".")[1] == key
            assert "." not in key, "a predicate matches a top-level key, not a path"
        assert PAYLOAD_LEAF not in ENCRYPTED_META_KEYS

    def test_leaves_every_other_leaf_in_the_clear(self):
        """Assert only the protected leaves are rewritten."""
        stored = encrypt_request_leaves(request_document())

        assert stored["task"] == "run-python"
        assert stored["target"] == "node-1"
        assert stored["meta"]["_service_name"] == "mysql-1"
        assert stored["tracking"] == {"allocation_id": None, "evaluation_id": None}

    def test_none_payload_is_left_alone(self):
        """Assert a ``None`` payload stays ``None`` rather than becoming a token."""
        stored = encrypt_request_leaves(request_document(payload=None))

        assert stored["payload"] is None

    def test_absent_meta_is_a_no_op(self):
        """Assert a document carrying no ``meta`` is returned unchanged."""
        document = {"task": "run-python", "target": "node-1", "payload": None}

        assert encrypt_request_leaves(document) == document

    def test_non_mapping_meta_is_a_no_op(self):
        """Assert a ``meta`` that is not an object yields no leaf to rewrite.

        The stored document is only as well-formed as whatever wrote it, and the
        walk has to stop rather than raise when a parent is the wrong shape.
        """
        document = request_document()
        document["meta"] = "not-a-mapping"

        stored = encrypt_request_leaves(document)

        assert stored["meta"] == "not-a-mapping"
        assert is_encrypted(stored["payload"])

    def test_meta_without_args_is_a_no_op(self):
        """Assert a ``meta`` carrying no ``args`` key gains none."""
        document = request_document()
        del document["meta"]["args"]

        stored = encrypt_request_leaves(document)

        assert "args" not in stored["meta"]

    def test_none_args_is_left_alone(self):
        """Assert a ``None`` ``args`` stays ``None``."""
        stored = encrypt_request_leaves(request_document(args=None))

        assert stored["meta"]["args"] is None

    def test_does_not_mutate_the_caller_document(self):
        """Assert the caller's document and its nested ``meta`` survive untouched."""
        document = request_document()

        encrypt_request_leaves(document)

        assert document["meta"]["args"] == EXECUTION_REQUEST_ARGS
        assert document["payload"] == "file://snippets/foo.py"

    def test_preserved_leaf_is_written_back_byte_identically(self):
        """Assert a leaf named in ``preserve`` is stored as the token it arrived as."""
        token = foreign_token()
        document = request_document(payload=token)

        stored = encrypt_request_leaves(document, preserve=(PAYLOAD_LEAF,))

        assert stored["payload"] == token
        assert is_encrypted(stored["meta"]["args"])

    def test_fresh_fernet_shaped_payload_is_encrypted(self):
        """Assert a fresh submission that merely looks encrypted is still encrypted.

        The provenance half of the pair the write path must not decide
        structurally: a caller-supplied document can legitimately be a valid
        Fernet token, and storing it in the clear would expose a real credential.
        """
        token = foreign_token()
        assert is_encrypted(token), "the fixture must be structurally a token"

        stored = encrypt_request_leaves(request_document(payload=token))

        assert stored["payload"] != token
        assert decrypt_request_leaves(stored)[0]["payload"] == token


class TestDecryptRequestLeaves:
    """Cover the read-path transform and its non-raising failure arm."""

    @pytest.mark.parametrize(
        "args",
        [
            "restore --password hunter2",
            ["restore", "--password", "hunter2"],
            {"password": "hunter2"},
            7,
        ],
        ids=["str", "list", "dict", "int"],
    )
    def test_round_trips_every_args_type(self, args: Any):
        """Assert JSON wrapping returns ``args`` as the type it was written with.

        :param args: The ``$.meta.args`` value to round-trip.
        """
        document = request_document(args=args)

        restored, unreadable = decrypt_request_leaves(encrypt_request_leaves(document))

        assert restored == document
        assert unreadable == ()

    def test_legacy_plaintext_row_is_passed_through(self):
        """Assert a row written before the migration ran keeps resolving."""
        document = request_document()

        restored, unreadable = decrypt_request_leaves(document)

        assert restored == document
        assert unreadable == ()

    def test_undecryptable_leaf_is_named_and_left_in_place(
        self, caplog: pytest.LogCaptureFixture
    ):
        """Assert a foreign token is reported, logged, and left as it stands.

        :param caplog: The capture fixture the warning is asserted against.
        """
        token = foreign_token()
        stored = encrypt_request_leaves(request_document(), preserve=(PAYLOAD_LEAF,))
        stored["payload"] = token

        with caplog.at_level(logging.WARNING):
            restored, unreadable = decrypt_request_leaves(stored)

        assert unreadable == (PAYLOAD_LEAF,)
        assert restored["payload"] == token
        assert restored["meta"]["args"] == EXECUTION_REQUEST_ARGS
        assert PAYLOAD_LEAF in caplog.text

    def test_does_not_mutate_the_stored_document(self):
        """Assert the document read out of the row survives untouched."""
        stored = encrypt_request_leaves(request_document())
        args_token = stored["meta"]["args"]

        decrypt_request_leaves(stored)

        assert stored["meta"]["args"] == args_token


class TestReencryptRequestLeaves:
    """Cover the structural, idempotent transform the migration applies."""

    def test_encrypts_a_plaintext_leaf(self):
        """Assert a leaf still in the clear is encrypted."""
        stored = reencrypt_request_leaves(request_document())

        assert is_encrypted(stored["meta"]["args"])
        assert is_encrypted(stored["payload"])

    @pytest.mark.parametrize(
        "args",
        [["restore", "--password", "hunter2"], {"password": "hunter2"}, 7],
        ids=["list", "dict", "int"],
    )
    def test_encrypts_a_non_string_leaf(self, args: Any):
        """Assert a stored row whose ``args`` is not a string is rewritten, not refused.

        The API merges a caller-supplied ``meta`` unvalidated, so the migration
        can meet an ``args`` of any JSON type. ``is_encrypted`` classifies a
        ``str`` and nothing else, so the transform has to decide by type before
        asking it rather than handing it whatever the row holds.

        :param args: The stored ``$.meta.args`` value to rewrite.
        """
        stored = reencrypt_request_leaves(request_document(args=args))

        assert is_encrypted(stored["meta"]["args"])
        assert decrypt_request_leaves(stored)[0]["meta"]["args"] == args

    def test_second_run_rewrites_nothing(self):
        """Assert re-running the migration leaves every leaf byte-identical."""
        once = reencrypt_request_leaves(request_document())

        assert reencrypt_request_leaves(once) == once

    def test_foreign_token_is_never_re_encrypted(self):
        """Assert ciphertext another key produced keeps its only copy of the plaintext."""
        token = foreign_token()

        stored = reencrypt_request_leaves(request_document(payload=token))

        assert stored["payload"] == token

    def test_fernet_shaped_plaintext_stays_in_the_clear(self):
        """Pin the accepted limitation of deciding structurally.

        The migration reads stored rows only, so it cannot tell a legacy
        plaintext that happens to be a well-formed token from ciphertext written
        under a key this process does not hold. Skipping is the safe direction:
        the alternative destroys the only copy of a foreign token's plaintext.
        """
        assert is_encrypted(FERNET_SHAPED_PLAINTEXT), (
            "the fixture must be misread as a token"
        )

        stored = reencrypt_request_leaves(
            request_document(payload=FERNET_SHAPED_PLAINTEXT)
        )

        assert stored["payload"] == FERNET_SHAPED_PLAINTEXT


class TestRedactRequestLeaves:
    """Cover the serialisation-only redaction the response layer applies."""

    def test_named_leaf_serialises_as_none(self):
        """Assert only the named leaf is blanked."""
        document = request_document()

        redacted = redact_request_leaves(document, [ARGS_LEAF])

        assert redacted["meta"]["args"] is None
        assert redacted["payload"] == "file://snippets/foo.py"

    def test_blanks_two_leaves_sharing_one_parent(self):
        """Assert redacting both ``meta`` leaves blanks both, not just the last.

        The walk copies each container on the way down. Copying ``meta`` once per
        leaf rather than once in total would leave the first leaf's write landing
        on a dict the returned document no longer references, so it would vanish
        with no error and the credential would serialise in full.
        """
        redacted = redact_request_leaves(request_document(), [ARGS_LEAF, CONFIG_LEAF])

        assert redacted["meta"]["args"] is None
        assert redacted["meta"]["config"] is None
        assert redacted["meta"]["_service_name"] == "mysql-1"

    def test_does_not_mutate_the_caller_document(self):
        """Assert the dumped document the caller passed survives untouched."""
        document = request_document()

        redact_request_leaves(document, ENCRYPTED_LEAVES)

        assert document["meta"]["args"] == EXECUTION_REQUEST_ARGS
        assert document["payload"] == "file://snippets/foo.py"


MASKED_ARGS = EXECUTION_REQUEST_MASKED_ARGS


class TestPublishMaskedArgs:
    """Cover the response-side swap of the raw arguments for their masked copy."""

    @staticmethod
    def _document(**meta: Any) -> dict[str, Any]:
        """Return a request document whose ``meta`` gains the given keys.

        :param meta: Keys to add to, or override in, the document's ``meta``.
        :return: The dumped execution request.
        """
        document = request_document()
        document["meta"].update(meta)
        return document

    def test_publishes_the_masked_copy_in_place_of_the_arguments(self):
        """Assert a row carrying a masked copy shows it where the arguments were."""
        document = self._document(**{MASKED_ARGS_META_KEY: MASKED_ARGS})

        published = publish_masked_args(document)

        assert published["meta"]["args"] == MASKED_ARGS
        assert published["meta"]["config"] == EXECUTION_REQUEST_CONFIG
        assert published["payload"] == EXECUTION_REQUEST_PAYLOAD

    def test_does_not_mutate_the_caller_document(self):
        """Assert the raw arguments survive in the document the caller passed."""
        document = self._document(**{MASKED_ARGS_META_KEY: MASKED_ARGS})

        publish_masked_args(document)

        assert document["meta"]["args"] == EXECUTION_REQUEST_ARGS

    def test_withholds_arguments_that_carry_no_masked_copy(self):
        """Assert a row recorded without a masked copy shows the placeholder."""
        published = publish_masked_args(request_document())

        assert published["meta"]["args"] == WITHHELD_ARGS_PLACEHOLDER

    @pytest.mark.parametrize("masked", ["", None, 7, ["--password", "***"]])
    def test_withholds_when_the_masked_copy_is_not_a_usable_string(self, masked):
        """Assert an empty or non-string masked copy is never published.

        :param masked: The value stored under the masked-copy key.
        """
        published = publish_masked_args(
            self._document(**{MASKED_ARGS_META_KEY: masked})
        )

        assert published["meta"]["args"] == WITHHELD_ARGS_PLACEHOLDER

    @pytest.mark.parametrize(
        "document",
        [
            {"task": "run-python", "target": "node-1", "meta": {"_snippet": "a.py"}},
            {"task": "run-python", "target": "node-1", "meta": {"args": None}},
            {"task": "run-python", "target": "node-1", "meta": {"args": ""}},
            {"task": "run-python", "target": "node-1"},
            {"task": "run-python", "target": "node-1", "meta": None},
            {"task": "run-python", "target": "node-1", "meta": "not-a-mapping"},
        ],
        ids=[
            "no-args",
            "null-args",
            "empty-args",
            "no-meta",
            "null-meta",
            "non-mapping-meta",
        ],
    )
    def test_a_document_without_arguments_is_returned_unchanged(self, document):
        """Assert there is nothing to withhold where no arguments were recorded.

        :param document: A dumped request holding no ``meta.args`` value.
        """
        assert publish_masked_args(document) == document

    def test_a_masked_copy_without_arguments_adds_no_arguments(self):
        """Assert a stray masked copy cannot invent arguments the run never had."""
        document = {
            "task": "run-python",
            "target": "node-1",
            "meta": {MASKED_ARGS_META_KEY: MASKED_ARGS},
        }

        assert "args" not in publish_masked_args(document)["meta"]

    def test_publishing_twice_changes_nothing_further(self):
        """Assert a gateway re-publishing an already-published body is a no-op."""
        for document in (
            request_document(),
            self._document(**{MASKED_ARGS_META_KEY: MASKED_ARGS}),
        ):
            once = publish_masked_args(document)

            assert publish_masked_args(once) == once


class TestWithholdDownloadReference:
    """Cover the response-side removal of a run's script download reference."""

    _DIGEST = "0" * 32
    _TOKEN = crypto_timestamp_serializer.dumps({"filename": "step.sh"}, salt="test")

    @staticmethod
    def _document() -> dict[str, Any]:
        """Return a request document carrying a script download reference.

        :return: The dumped execution request.
        """
        document = request_document()
        document["meta"].update(
            {
                "snippet_source": (
                    "https://pmm/extensions/artifacts/download/"
                    f"{TestWithholdDownloadReference._TOKEN}"
                ),
                "md5_checksum": TestWithholdDownloadReference._DIGEST,
                "_snippet_filename": "step.sh",
            }
        )
        return document

    def test_drops_the_download_reference_and_keeps_the_rest(self):
        """Assert only the download URL and checksum leave the published ``meta``."""
        document = self._document()

        published = withhold_download_reference(document)

        assert "snippet_source" not in published["meta"]
        assert "md5_checksum" not in published["meta"]
        assert published["meta"]["_snippet_filename"] == "step.sh"
        assert published["meta"]["args"] == EXECUTION_REQUEST_ARGS
        assert published["payload"] == EXECUTION_REQUEST_PAYLOAD

    def test_does_not_mutate_the_caller_document(self):
        """Assert the stored reference survives in the document the caller passed."""
        document = self._document()

        withhold_download_reference(document)

        assert document == self._document()

    @pytest.mark.parametrize(
        "document",
        [
            {"task": "run-python", "target": "node-1", "meta": {"args": "x"}},
            {"task": "run-python", "target": "node-1"},
            {"task": "run-python", "target": "node-1", "meta": None},
            {"task": "run-python", "target": "node-1", "meta": "not-a-mapping"},
        ],
        ids=["no-reference", "no-meta", "null-meta", "non-mapping-meta"],
    )
    def test_a_document_without_a_reference_is_returned_unchanged(self, document):
        """Assert there is nothing to drop where no reference was recorded.

        :param document: A dumped request holding no download reference.
        """
        assert withhold_download_reference(document) == document

    def test_withholding_twice_changes_nothing_further(self):
        """Assert a gateway re-publishing an already-published body is a no-op."""
        once = withhold_download_reference(self._document())

        assert withhold_download_reference(once) == once

    def test_replaces_every_quote_of_the_reference_elsewhere(self):
        """Assert an executor event quoting the URL and checksum publishes neither."""
        document = self._document()
        source = document["meta"]["snippet_source"]
        digest = document["meta"]["md5_checksum"]
        document["tracking"] = {
            "task_states": {
                "run-script": {
                    "Events": [
                        {
                            "DisplayMessage": (
                                f'failed to download "{source}?checksum=md5:{digest}"'
                            ),
                            "ExitCode": 1,
                        }
                    ]
                }
            }
        }

        published = withhold_download_reference(document)

        assert published["tracking"]["task_states"]["run-script"]["Events"] == [
            {
                "DisplayMessage": (
                    f'failed to download "{WITHHELD_PLACEHOLDER}'
                    f'?checksum=md5:{WITHHELD_PLACEHOLDER}"'
                ),
                "ExitCode": 1,
            }
        ]
        assert source not in json.dumps(published)
        assert digest not in json.dumps(published)

    def test_replaces_the_token_in_a_url_quoted_in_another_form(self):
        """Assert the token is withheld from a URL quoted under another host."""
        document = self._document()
        source = document["meta"]["snippet_source"]
        token = source.rsplit("/", 1)[-1]
        redirected = source.replace("https://pmm/", "https://pmm.example:8443/")
        document["tracking"] = {"error": f'Get "{redirected}": connection refused'}

        published = withhold_download_reference(document)

        assert published["tracking"]["error"] == (
            'Get "https://pmm.example:8443/extensions/artifacts/download/'
            f'{WITHHELD_PLACEHOLDER}": connection refused'
        )
        assert token not in json.dumps(published)

    @pytest.mark.parametrize(
        ("meta", "expected"),
        [
            (None, ()),
            ({"snippet_source": "", "md5_checksum": None}, ()),
            (
                {"snippet_source": "https://u", "md5_checksum": _DIGEST},
                ("https://u", _DIGEST),
            ),
            (
                {
                    "snippet_source": f"https://u/artifacts/download/{_TOKEN}",
                    "md5_checksum": _DIGEST,
                },
                (f"https://u/artifacts/download/{_TOKEN}", _DIGEST, _TOKEN),
            ),
            ({"snippet_source": "https://u/step.sh"}, ("https://u/step.sh",)),
            (
                {"snippet_source": "https://u/artifacts/download/e"},
                ("https://u/artifacts/download/e",),
            ),
            (
                {"snippet_source": "https://u/artifacts/download/t.k.signature"},
                ("https://u/artifacts/download/t.k.signature",),
            ),
            ({"snippet_source": "https://[u/artifacts/download/t.k"}, ()),
            ({"snippet_source": "u/artifacts/download/t.k"}, ()),
            ({"md5_checksum": "d"}, ()),
        ],
        ids=[
            "none",
            "empty-values",
            "no-path",
            "with-token",
            "other-url",
            "short-download-segment",
            "short-signature",
            "unparseable-url",
            "relative-url",
            "malformed-checksum",
        ],
    )
    def test_quotes_only_values_in_a_reference_form(self, meta, expected):
        """Assert only values in the form a download reference takes are searched for.

        :param meta: The request's ``meta``.
        :param expected: The values the reference contributes.
        """
        assert withheld_download_values(meta) == expected

    @pytest.mark.parametrize(
        "reference",
        [
            {"snippet_source": "https://example/step.sh"},
            {"md5_checksum": "e"},
            {"snippet_source": "e"},
            {"snippet_source": "https://example/artifacts/download/e"},
        ],
        ids=["other-url", "malformed-checksum", "relative-url", "short-token"],
    )
    def test_a_value_of_another_form_is_dropped_and_rewrites_no_text(self, reference):
        """Assert such a value leaves ``meta`` but stays quoted where it occurs.

        :param reference: The download reference values the run recorded.
        """
        document = request_document()
        document["meta"].update({"_snippet_filename": "step.sh", **reference})
        document["tracking"] = {"note": "fetched step.sh on node-1"}

        published = withhold_download_reference(document)

        assert not published["meta"].keys() & set(DOWNLOAD_REFERENCE_META_KEYS)
        assert published["meta"]["_snippet_filename"] == "step.sh"
        assert published["target"] == "node-1"
        assert published["tracking"] == document["tracking"]

    def test_takes_a_compressed_token_as_the_token(self):
        """Assert a token whose payload the serializer compressed is still withheld."""
        token = crypto_timestamp_serializer.dumps({"filename": "a" * 200}, salt="test")
        source = f"https://u/artifacts/download/{token}"

        assert token.startswith("."), "the payload should have been compressed"
        assert withheld_download_values({"snippet_source": source}) == (source, token)

    def test_replaces_a_quote_in_a_mapping_key(self):
        """Assert a reference used as a key in nested ``meta`` is withheld too."""
        document = self._document()
        source = document["meta"]["snippet_source"]
        document["meta"]["downloads"] = {source: "failed", "other": "ok"}

        published = withhold_download_reference(document)

        assert published["meta"]["downloads"] == {
            WITHHELD_PLACEHOLDER: "failed",
            "other": "ok",
        }
        assert source not in json.dumps(published)

    def test_keys_that_read_the_same_once_rewritten_keep_the_later_value(self):
        """Assert a rewritten key colliding with another keeps the later value."""
        value = {"x-secret": 1, f"x-{WITHHELD_PLACEHOLDER}": 2, 3: "secret"}

        assert withhold_quoted_values(value, ("secret",)) == {
            f"x-{WITHHELD_PLACEHOLDER}": 2,
            3: WITHHELD_PLACEHOLDER,
        }

    def test_leaves_values_other_than_strings_alone(self):
        """Assert numbers, booleans and ``None`` survive the replacement."""
        value = {"a": [1, True, None, "x-secret-y"], "b": 2.5}

        assert withhold_quoted_values(value, ("secret",)) == {
            "a": [1, True, None, f"x-{WITHHELD_PLACEHOLDER}-y"],
            "b": 2.5,
        }


class TestRedactRequestLeavesForLog:
    """Cover the rendering of a request for a log line."""

    def test_redacts_every_protected_leaf(self):
        """Assert no protected leaf keeps its value."""
        redacted = redact_request_leaves_for_log(request_document())

        assert redacted["meta"]["args"] == REDACTED_LEAF
        assert redacted["meta"]["config"] == REDACTED_LEAF
        assert redacted["payload"] == REDACTED_LEAF

    def test_leaves_every_other_leaf_readable(self):
        """Assert a log line still identifies the run it describes."""
        redacted = redact_request_leaves_for_log(request_document())

        assert redacted["task"] == "run-python"
        assert redacted["target"] == "node-1"
        assert redacted["meta"]["_service_name"] == "mysql-1"

    def test_an_absent_leaf_stays_absent(self):
        """Assert a request with no payload does not log as if it had one."""
        redacted = redact_request_leaves_for_log(request_document(payload=None))

        assert redacted["payload"] is None

    def test_does_not_mutate_the_caller_document(self):
        """Assert the document the caller passed keeps its values."""
        document = request_document()

        redact_request_leaves_for_log(document)

        assert document["meta"]["args"] == EXECUTION_REQUEST_ARGS
        assert document["payload"] == EXECUTION_REQUEST_PAYLOAD


class TestTasksClientLogPolicy:
    """Cover the log settings every Tasks API client is constructed with."""

    @pytest.mark.asyncio
    async def test_a_schedule_body_logs_no_protected_leaf(self, caplog):
        """Keep a periodic-task body's nested leaves out of the request log line."""
        client = RemoteAPI(endpoint="http://localhost:8000/", **TASKS_CLIENT_LOG_POLICY)
        with aioresponses() as tasks_service:
            tasks_service.post("http://localhost:8000/backup/periodic/", payload={})
            with caplog.at_level(logging.DEBUG, logger=client.logger.name):
                async with client:
                    await client.post(
                        "backup/periodic/",
                        json={
                            "name": "nightly",
                            "execute_request": {
                                "meta": {
                                    "args": EXECUTION_REQUEST_ARGS,
                                    "config": EXECUTION_REQUEST_CONFIG,
                                },
                                "payload": EXECUTION_REQUEST_PAYLOAD,
                            },
                        },
                    )

        sending = [
            r.getMessage() for r in caplog.records if "Sending" in r.getMessage()
        ]
        assert len(sending) == 1
        assert "backup/periodic/" in sending[0]
        assert "nightly" not in sending[0]
        for secret in (
            EXECUTION_REQUEST_ARGS,
            EXECUTION_REQUEST_CONFIG,
            EXECUTION_REQUEST_PAYLOAD,
        ):
            assert secret not in sending[0]

    def test_withholds_request_and_response_bodies(self):
        """Assert the policy sets the one flag that keeps both bodies unlogged."""
        assert TASKS_CLIENT_LOG_POLICY == {"withhold_body_log": True}
