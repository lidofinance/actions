import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from harbor_helper.common import WorkflowError
from harbor_helper.dockerfile import _flags, _mount_options, _words, check_dhi, image_references


class DockerfileReferencesTests(unittest.TestCase):
    def images(self, text: str, **arguments: str) -> list[str]:
        return [reference.image for reference in image_references(text, arguments)]

    def test_multistage_global_args_platform_aliases_and_indices(self) -> None:
        self.assertEqual(self.images(
            'ARG REGISTRY=dhi.io\n'
            'ARG BASE="${REGISTRY}/node:22-dev"\n'
            'FROM --platform=$BUILDPLATFORM $BASE AS builder\n'
            'RUN echo build\n'
            'FROM builder AS tests\n'
            'FROM dhi.io/node:22\n'
            'COPY --from=builder /app /app\n'
            'COPY --from=0 /other /other\n'
            'RUN --mount=type=bind,from=tests,target=/test echo test\n'
        ), ["dhi.io/node:22-dev", "dhi.io/node:22"])

    def test_all_external_sources_including_unused_stages_are_checked(self) -> None:
        self.assertEqual(self.images(
            'FROM alpine:3 AS unused\n'
            'FROM dhi.io/nginx:1\n'
            'COPY --from=busybox:1 /bin/true /bin/true\n'
            'RUN --mount=type=bind,from=ubuntu:24.04,target=/tmp echo test\n'
        ), ["alpine:3", "dhi.io/nginx:1", "busybox:1", "ubuntu:24.04"])

    def test_quoted_flags_and_tab_separators_cannot_hide_external_images(self) -> None:
        self.assertEqual(self.images(
            'FROM dhi.io/nginx:1\n'
            'COPY --from="busybox:1" /bin/true /bin/true\n'
            "RUN --network=default\t--mount='type=bind,from=alpine:3,target=/tmp' echo test\n"
        ), ["dhi.io/nginx:1", "busybox:1", "alpine:3"])

    def test_flags_without_a_value_do_not_hide_later_flags(self) -> None:
        self.assertEqual(self.images(
            'FROM dhi.io/nginx:1 AS base\n'
            'COPY --link --from=busybox:1 /bin/true /bin/true\n'
            'COPY --link --from=base /a /b\n'
        ), ["dhi.io/nginx:1", "busybox:1"])

    def test_mount_csv_and_case_cannot_hide_external_images(self) -> None:
        for mount in (
            'type=bind,FROM=alpine:3,target=/test',
            'type=bind,"from=alpine:3",target=/test',
            'type=bind, from=alpine:3,target=/test',
        ):
            with self.subTest(mount=mount):
                self.assertEqual(self.images(
                    f"FROM dhi.io/nginx:1\nRUN --mount='{mount}' echo test\n"
                ), ["dhi.io/nginx:1", "alpine:3"])

    def test_multiline_comments_and_digest(self) -> None:
        image = "dhi.io/nginx@sha256:" + "a" * 64
        references = image_references(
            '# syntax=docker/dockerfile:1\n'
            '# escape=\\\n'
            '# FROM nginx:alpine\n'
            'FROM \\\n'
            '# comment in a continuation\n'
            f'  {image}\n',
            {},
        )
        self.assertEqual([reference.image for reference in references], [image])
        self.assertEqual(references[0].line, 4)

    def test_actual_build_arguments_override_dockerfile_defaults(self) -> None:
        self.assertEqual(self.images(
            'ARG BUILD_VERSION=latest\nFROM dhi.io/node:$BUILD_VERSION\n',
            BUILD_VERSION="22",
        ), ["dhi.io/node:22"])

    def test_stage_args_do_not_change_subsequent_from_global_scope(self) -> None:
        self.assertEqual(self.images(
            'ARG BASE=dhi.io/node:22\nFROM $BASE\n'
            'ARG BASE=alpine:3\nFROM $BASE\n'
        ), ["dhi.io/node:22", "dhi.io/node:22"])

    def test_text_is_cut_into_lines_words_and_flags_as_buildkit_cuts_it(self) -> None:
        for text in (
            'RUN echo \\\\\nFROM busybox:1\n',  # two backslashes do not continue a line
            'RUN echo \\\u00a0\nFROM busybox:1\n',  # nor does a backslash before other whitespace
            'RUN echo \\\x0b\nFROM busybox:1\n',
            'RUN echo \\\n\x1c\nFROM busybox:1\n',  # \x1c is not whitespace: the RUN ends there
            'COPY --link\x0b--from=busybox:1 /a /b\n',  # flags are split at \v, \f
            'COPY --chown=1\u00a0--from=busybox:1 /a /b\n',  # and at the bytes 0x85 and 0xa0
            'COPY --chown=1\\\n  --from=busybox:1 /a /b\n',  # a continued line keeps its indent
            "COPY --'fr\\om'=busybox:1 /a /b\n",  # a backslash escapes inside quotes too
            'RUN --mount="type=bind,fr\\om=busybox:1,target=/x" true\n',
        ):
            with self.subTest(text=text):
                self.assertEqual(
                    self.images('FROM dhi.io/nginx:1\n' + text), ["dhi.io/nginx:1", "busybox:1"]
                )
        # A stage built FROM another stage runs its ONBUILD triggers.
        self.assertEqual(self.images(
            'FROM dhi.io/nginx:1 AS base\nONBUILD COPY --from=busybox:1 /a /b\n'
            'ONBUILD\tRUN --mount=from=alpine:3,target=/m true\nFROM base\n'
        ), ["dhi.io/nginx:1", "busybox:1", "alpine:3"])
        # One ARG may declare several variables.
        self.assertEqual(self.images(
            'ARG BASE=dhi.io/nginx:1\nARG X=1 BASE=busybox:1\nFROM $BASE\n'
        ), ["busybox:1"])
        # A number names a stage in COPY --from, and an image in RUN --mount.
        self.assertEqual(self.images(
            'FROM dhi.io/nginx:1\nCOPY --from=0 /a /b\nRUN --mount=from=0,target=/m true\n'
        ), ["dhi.io/nginx:1", "0"])

    def test_standard_frontend_is_accepted_in_every_directive_form(self) -> None:
        for directive in (
            '# syntax=docker/dockerfile:1', '// syntax=docker/dockerfile:1.9',
            '# syntax=docker/dockerfile:1 \t', '# syntax=docker/dockerfile:1.14.1',
            '# syntax=docker.io/docker/dockerfile:1.29.0',
        ):
            with self.subTest(directive=directive):
                self.assertEqual(self.images(f'{directive}\nFROM dhi.io/nginx:1\n'), ["dhi.io/nginx:1"])

    def test_a_word_is_read_in_one_pass_as_buildkit_reads_it(self) -> None:
        arguments = 'ARG e=busybox\nARG evil=dhi.io/nginx:1\n'
        # A quote or an escape ends the variable name: this is $e, not $evil.
        for word in ("$e''vil", '$e""vil', '$e\\vil', '${e}vil', '"$e"vil'):
            with self.subTest(word=word):
                self.assertEqual(self.images(arguments + f'FROM {word}\n'), ["busyboxvil"])
        self.assertEqual(self.images(arguments + "ARG ref=$e''vil\nFROM $ref\n"), ["busyboxvil"])
        self.assertEqual(self.images(arguments + 'FROM "$evil"\n'), ["dhi.io/nginx:1"])
        self.assertEqual(self.images('FROM "dhi.io"/\'nginx\':\\1\n'), ["dhi.io/nginx:1"])

    def test_onbuild_triggers_are_read_as_buildkit_reads_them(self) -> None:
        # The trigger text is parsed again, so a byte order mark before it is dropped.
        self.assertEqual(self.images(
            'FROM dhi.io/nginx:1 AS base\nONBUILD \ufeffCOPY --from=busybox:1 /a /b\nFROM base\n'
        ), ["dhi.io/nginx:1", "busybox:1"])
        # It runs in a later stage, so it may name a stage declared after it.
        references = image_references(
            'FROM dhi.io/nginx:1 AS base\nONBUILD COPY --from=tools /t /t\nONBUILD COPY --from=1 /t /t\n'
            'ONBUILD RUN --mount=from=alpine:3,target=/m true\nFROM dhi.io/node:22 AS tools\nFROM base\n', {}
        )
        self.assertEqual(
            [(reference.line, reference.instruction, reference.image) for reference in references],
            [(1, "FROM", "dhi.io/nginx:1"), (5, "FROM", "dhi.io/node:22"), (4, "ONBUILD RUN", "alpine:3")],
        )
        # Behind a byte order mark BuildKit accepts a trigger of a trigger.
        self.assertEqual(self.images(
            'FROM dhi.io/nginx:1 AS base\nONBUILD \ufeffONBUILD COPY --from=busybox:1 /a /b\n'
            'ONBUILD \ufeffONBUILD \ufeffONBUILD RUN --mount=from=alpine:3,target=/m true\n'
            'FROM base AS next\nFROM next\n'
        ), ["dhi.io/nginx:1", "busybox:1", "alpine:3"])
        with self.assertRaisesRegex(WorkflowError, "line 3: missing instruction arguments"):
            self.images('FROM dhi.io/nginx:1 AS base\n\nONBUILD HEALTHCHECK\nFROM base\n')

    def test_values_buildkit_sets_itself_or_that_grow_without_end(self) -> None:
        # BuildKit puts its own value into SOURCE_DATE_EPOCH, so FROM cannot rely on the default.
        self.assertEqual(
            self.images('ARG SOURCE_DATE_EPOCH=1700000000\nFROM dhi.io/nginx:1\n'), ["dhi.io/nginx:1"]
        )
        with self.assertRaisesRegex(WorkflowError, "unresolved image ARG SOURCE_DATE_EPOCH"):
            self.images('ARG SOURCE_DATE_EPOCH=hi.io\nFROM d${SOURCE_DATE_EPOCH}/nginx:1\n')
        # Another ARG may use it, as long as the value does not reach FROM.
        derived = 'ARG SOURCE_DATE_EPOCH=0\nARG CREATED=$SOURCE_DATE_EPOCH\n'
        self.assertEqual(self.images(derived + 'FROM dhi.io/nginx:1\n'), ["dhi.io/nginx:1"])
        with self.assertRaisesRegex(WorkflowError, "line 3: unresolved image ARG SOURCE_DATE_EPOCH"):
            self.images(derived + 'FROM dhi.io/nginx:$CREATED\n')
        doubling = 'ARG a0=aaaaaaaa\n' + ''.join(f'ARG a{n + 1}=$a{n}$a{n}\n' for n in range(60))
        with self.assertRaisesRegex(WorkflowError, "image ARG value is too long"):
            self.images(doubling + 'FROM dhi.io/nginx:1\n')
        self.assertEqual(
            self.images('ARG LONG=' + 'a' * 10000 + '\nFROM dhi.io/nginx:1\n'), ["dhi.io/nginx:1"]
        )
        chain = 'FROM dhi.io/nginx:1 AS base\nONBUILD {}COPY --from=busybox:1 / /\nFROM base\n'
        self.assertEqual(self.images(chain.format('\ufeffONBUILD ' * 100)), ["dhi.io/nginx:1", "busybox:1"])
        with self.assertRaisesRegex(WorkflowError, "line 2: too many nested ONBUILD"):
            self.images(chain.format('\ufeffONBUILD ' * 101))

    def test_ports_of_the_buildkit_splitters(self) -> None:
        self.assertEqual(_flags('--a="1 2" --b\\=3 "--c=4" x --d'), (['--a=1 2', '--b=3'], '"--c=4" x --d'))
        self.assertEqual(_flags('--a -- --b'), (['--a'], ' --b'))
        self.assertEqual(_words('A=1 B="2 3" C=\\ 4 D'), ['A=1', 'B="2 3"', 'C=\\ 4', 'D'])
        self.assertEqual(_mount_options('a=1,"b=2,3","c=""4""",', 1), ['a=1', 'b=2,3', 'c="4"', ''])
        for value in ('a="1"', '"a=1', '"a=1"b'):
            with self.subTest(value=value), self.assertRaises(WorkflowError):
                _mount_options(value, 1)

    def test_unsupported_or_ambiguous_syntax_fails_closed(self) -> None:
        for text in (
            'FROM $MISSING\n',
            'ARG BASE\nFROM ${BASE}\n',
            'FROM ${BASE:-nginx:1}\n',
            'FROM dhi.io/nginx:1\nRUN <<EOF\nFROM busybox\nEOF\n',
            '# escape=`\nFROM dhi.io/nginx:1\n',
            '# syntax=attacker/frontend:1\nFROM dhi.io/nginx:1\n',
            '\ufeff# syntax=attacker/frontend:1\nFROM dhi.io/nginx:1\n',
            '# syntax=attacker/frontend:1 docker/dockerfile:1\nFROM dhi.io/nginx:1\n',
            '# syntax=docker/dockerfile:1\rx\nFROM dhi.io/nginx:1\n',
            '# syntax=dockerzio/docker/dockerfile:1\nFROM dhi.io/nginx:1\n',
            # Frontends before 1.2 read these two lines as COPY --chown=1 --from=busybox:1.
            '# syntax=docker/dockerfile:1.1\nFROM dhi.io/nginx:1\nCOPY --chown=\\\\\n1 --from=busybox:1 /a /b\n',
            '# syntax=docker/dockerfile:1.0.2\nFROM dhi.io/nginx:1\n',
            # Frontends 1.2 and 1.3 do not continue the RUN line; the newer ones do.
            '# syntax=docker/dockerfile:1.2\nFROM dhi.io/nginx:1\nRUN echo \\\r\r\nCOPY --from=busybox:1 /a /b\n',
            '# syntax=docker/dockerfile:1.8\nFROM dhi.io/nginx:1\n',
            # Frontends before 1.11 clear the value at the second ARG, the newer ones keep it.
            'ARG P=dhi.io/\nARG P\nFROM ${P}nginx:1\n',
            # A quoted or escaped "$" stays in the text.
            "ARG BASE=dhi.io/nginx:1\nFROM '$BASE'\n",
            'ARG BASE=dhi.io/nginx:1\nFROM \\$BASE\n',
            'FROM dhi.io/nginx:1\nCOPY --from=' + '9' * 5000 + ' /a /b\n',
            '# syntax=docker/dockerfile:1@sha256:' + 'a' * 64 + '\nFROM dhi.io/nginx:1\n',
            '# syntax=docker/dockerfile:1.29.0@sha256:' + 'a' * 64 + '\nFROM dhi.io/nginx:1\n',
            '// syntax=attacker/frontend:1\nFROM dhi.io/nginx:1\n',
            '#!/bin/sh\n//SYNTAX = attacker/frontend:1\nFROM dhi.io/nginx:1\n',
            '{"syntax": "attacker/frontend:1"}\n',
            'FROM dhi.io/nginx:1\rFROM busybox:1\n',
            'ARG --x BASE=busybox:1\nFROM dhi.io/nginx:1\n',
            'FROM dhi.io/nginx:1\nCOPY --from=99 /bin/a /bin/a\n',
            'ARG BASE=dhi.io/node:22\nFROM $BASE\nARG BASE=nginx\n'
            'RUN --mount=from=${BASE},target=/test echo test\n',
            'FROM dhi.io/nginx:1\nCOPY --from=$BASE /bin/a /bin/a\n',
            'FROM dhi.io/nginx:1 AS\n',
            'FROM "dhi.io/nginx:1\n',
            'FROM dhi.io/nginx:1\nCOPY --from /a /a\n',
            'FROM dhi.io/nginx:1\\',
            'RUN echo no-stage\n',
        ):
            with self.subTest(text=text), self.assertRaises(WorkflowError):
                self.images(text)


class DhiPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.dockerfile = self.root / "Dockerfile"
        self.policy = self.root / "exceptions.json"
        self.summary = self.root / "summary.md"
        self.dockerfile.write_text("FROM dhi.io/nginx:1\n")
        self.policy.write_text(json.dumps({"exceptions": []}))

    def environment(self, target: str = "prod", **overrides: str) -> dict[str, str]:
        return {
            "TARGET": target,
            "GITHUB_REPOSITORY": "example/application",
            "DHI_POLICY": str(self.policy),
            "DOCKERFILE": str(self.dockerfile),
            "BUILD_VERSION": "v1.2.3",
            "BUILD_BRANCH": "main",
            "BUILD_COMMIT": "a" * 40,
            "GITHUB_STEP_SUMMARY": str(self.summary),
            **overrides,
        }

    def check(self, target: str = "prod", **overrides: str) -> str:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            check_dhi(
                self.environment(target, **overrides), policy_path=self.policy,
                today=date(2026, 10, 16),
            )
        return output.getvalue()

    def exception(self, **overrides: object) -> dict:
        return {
            "repository": "example/application",
            "targets": ["prod"],
            "image": "nginx:alpine",
            "reason": "Temporary migration exception",
            "expires": "2026-11-01",
            **overrides,
        }

    def set_exceptions(self, *entries: dict) -> None:
        self.policy.write_text(json.dumps({"exceptions": list(entries)}))

    def test_dhi_is_allowed_for_all_targets(self) -> None:
        for target in ("dev", "staging", "prod", "critical"):
            with self.subTest(target=target):
                self.assertIn("All Dockerfile image references use DHI", self.check(target))

    def test_lido_mirror_of_dhi_is_allowed(self) -> None:
        for image in ("lidofinance/dhi-node:24", "docker.io/lidofinance/dhi-python:3.12"):
            self.dockerfile.write_text(f"FROM {image}\n")
            with self.subTest(image=image):
                self.assertIn("All Dockerfile image references use DHI", self.check())

    def test_non_dhi_warns_in_dev_and_blocks_all_other_targets(self) -> None:
        self.dockerfile.write_text("FROM nginx:alpine\n")
        self.assertIn("::warning::DHI:", self.check("dev"))
        for target in ("staging", "prod", "critical"):
            with self.subTest(target=target), self.assertRaisesRegex(WorkflowError, "blocks publication"):
                self.check(target)
        summary = self.summary.read_text()
        self.assertIn("DHI base-image policy", summary)
        self.assertIn("> [!WARNING]", summary)
        self.assertIn("> - `line 1 FROM: nginx:alpine is not a DHI image", summary)

    def test_summary_has_no_warning_without_findings_and_keeps_text_in_code(self) -> None:
        self.check()
        self.assertNotIn("[!WARNING]", self.summary.read_text())
        self.dockerfile.write_text("FROM a`b|[x](y)\n")
        self.check("dev")
        self.assertIn("> - `Dockerfile line 1: invalid image reference 'a'b|[x](y)'`\n", self.summary.read_text())

    def test_registry_lookalikes_are_not_implicitly_allowed(self) -> None:
        for image in (
            "dhi.io.attacker.example/nginx", "attacker.example/dhi.io/nginx",
            "docker.io/dhi.io/nginx", "dhi.io:5000/nginx", "scratchy",
            "attacker.example/lidofinance/dhi-node", "lidofinance/dhi", "lidofinance/node",
            "docker.io.attacker.example/lidofinance/dhi-node", "otherorg/lidofinance/dhi-node",
        ):
            self.dockerfile.write_text(f"FROM {image}\n")
            with self.subTest(image=image), self.assertRaises(WorkflowError):
                self.check()

    def test_unused_non_dhi_build_stage_is_not_ignored(self) -> None:
        self.dockerfile.write_text("FROM alpine:3 AS unused\nFROM dhi.io/nginx:1\n")
        with self.assertRaises(WorkflowError):
            self.check()

    def test_external_copy_and_mount_sources_are_enforced(self) -> None:
        for instruction in (
            'COPY --from="nginx:alpine" /a /a',
            "RUN --mount=type=bind,from=nginx:alpine,target=/test echo test",
        ):
            self.dockerfile.write_text(f"FROM dhi.io/nginx:1\n{instruction}\n")
            with self.subTest(instruction=instruction), self.assertRaises(WorkflowError):
                self.check()

    def test_exact_active_scoped_exception_allows_and_is_logged(self) -> None:
        self.dockerfile.write_text("FROM nginx:alpine\n")
        self.set_exceptions(self.exception())
        output = self.check()
        self.assertIn("Approved DHI exception:", output)
        self.assertIn("Temporary migration exception", output)
        self.assertIn("Approved exceptions: 1", self.summary.read_text())

    def test_exception_cannot_be_reused_for_other_repository_target_or_image(self) -> None:
        self.dockerfile.write_text("FROM nginx:alpine\n")
        for overrides in (
            {"repository": "example/other"}, {"targets": ["dev"]},
            {"image": "nginx:other"}, {"expires": "2026-10-15"},
        ):
            self.set_exceptions(self.exception(**overrides))
            with self.subTest(overrides=overrides), self.assertRaises(WorkflowError):
                self.check()

    def test_expiry_day_is_inclusive(self) -> None:
        self.dockerfile.write_text("FROM nginx:alpine\n")
        self.set_exceptions(self.exception(expires="2026-10-16"))
        self.check()

    def test_scratch_is_allowed(self) -> None:
        self.dockerfile.write_text("FROM scratch\n")
        self.check()

    def test_parsing_failures_warn_only_in_dev_and_cannot_be_excepted(self) -> None:
        self.dockerfile.write_text("FROM $MISSING\n")
        self.assertIn("unresolved image ARG", self.check("dev"))
        with self.assertRaises(WorkflowError):
            self.check()

    def test_missing_or_invalid_trusted_policy_fails_even_in_dev(self) -> None:
        self.policy.unlink()
        with self.assertRaises(WorkflowError):
            self.check("dev")
        for policy in ({}, {"exceptions": None}, {"exceptions": [{}]}):
            self.policy.write_text(json.dumps(policy))
            with self.subTest(policy=policy), self.assertRaises(WorkflowError):
                self.check("dev")

    def test_invalid_or_wildcard_exceptions_are_rejected(self) -> None:
        for overrides in (
            {"repository": "example/*"}, {"targets": ["*"]},
            {"image": "nginx:*"}, {"reason": ""},
            {"expires": "invalid"}, {"targets": "prod"},
            {"expires": "20261101"},
        ):
            self.set_exceptions(self.exception(**overrides))
            with self.subTest(overrides=overrides), self.assertRaises(WorkflowError):
                self.check("dev")

    def test_unknown_target_fails_closed(self) -> None:
        with self.assertRaisesRegex(WorkflowError, "Unknown DHI policy target"):
            self.check("other")

    def test_missing_build_metadata_fails_even_in_dev(self) -> None:
        for argument in ("BUILD_VERSION", "BUILD_BRANCH", "BUILD_COMMIT"):
            with self.subTest(argument=argument), self.assertRaises(WorkflowError):
                self.check("dev", **{argument: ""})

    def test_without_a_snapshot_there_are_no_exceptions(self) -> None:
        self.dockerfile.write_text("FROM nginx:alpine\n")
        with self.assertRaisesRegex(WorkflowError, "blocks publication"):
            check_dhi(self.environment(DHI_POLICY=""))
        self.assertIn("Approved exceptions: 0", self.summary.read_text())


if __name__ == "__main__":
    unittest.main()
