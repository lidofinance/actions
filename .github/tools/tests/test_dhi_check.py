import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'actions/k8s-harbor-helper'))
import dhi_check  # noqa: E402
from harbor_helper.dockerfile import DHI_PREFIXES  # noqa: E402


def images(text):
    return list(dhi_check.base_images(text.splitlines()))


class BaseImageTests(unittest.TestCase):
    def test_stages_and_scratch_are_not_images(self):
        text = 'FROM node:24 AS build\nFROM build AS test\nFROM scratch\nfrom Test\n'
        self.assertEqual(images(text), [(1, 'node:24')])

    def test_arg_defaults_are_substituted(self):
        text = 'ARG V=24\nARG OS="alpine"\nFROM --platform=$BUILDPLATFORM node:${V}-$OS\nFROM ${X:-python:3}\n'
        self.assertEqual(images(text), [(3, 'node:24-alpine'), (4, 'python:3')])

    def test_arg_defaults_can_use_earlier_args(self):
        text = 'ARG REGISTRY=dhi.io\nARG BASE=${REGISTRY}/node:24\nARG OTHER=$MISSING/node\nFROM $BASE\nFROM $OTHER\n'
        self.assertEqual(images(text), [(4, 'dhi.io/node:24'), (5, '$MISSING/node')])

    def test_comment_does_not_end_or_continue_an_instruction(self):
        self.assertEqual(images('# note \\\nFROM a\nRUN x \\\n# note\nFROM y\nFROM b\n'), [(2, 'a'), (6, 'b')])

    def test_continued_from_is_read_from_its_first_line(self):
        text = 'FROM \\\n  --platform=linux/amd64 \\\n\n  # note\n  alpine:3 \\\n  AS a\nFROM no\\\nde:1\\\n AS b\nFROM b\n'
        self.assertEqual(images(text), [(1, 'alpine:3'), (7, 'node:1')])

    def test_text_joined_from_args_cannot_leave_the_code_span(self):
        self.assertEqual(images('ARG A=${\nARG B=X:-`|[x](y)<b>}\nFROM node$A$B\nFROM ${X:-}\n'), [(3, None), (4, None)])

    def test_variable_without_a_default_stays_as_written(self):
        text = 'ARG V\nFROM node:${V}-alpine\nARG LATE=x\nFROM $LATE\n'
        self.assertEqual(images(text), [(2, 'node:${V}-alpine'), (4, '$LATE')])

    def test_copy_and_mount_sources_are_images(self):
        text = (
            'FROM node:24 AS build\n'
            'COPY --from=BUILD /a /b\n'
            'COPY --chown=1:1 --from=ghcr.io/astral-sh/uv:0.8 /uv /bin/\n'
            'ADD --from=0 /x /y\n'
            'RUN --mount=type=cache,target=/c --mount=type=bind,from=dhi.io/busybox,target=/b true\n'
            'COPY /src --from=node:20 /dst\n'
            'RUN echo --mount=from=alpine\n'
            'COPY --from=$IMG /a /b\n'
            'COPY --from=`x` /a /b\n'
        )
        self.assertEqual(images(text), [
            (1, 'node:24'), (3, 'ghcr.io/astral-sh/uv:0.8'), (5, 'dhi.io/busybox'), (8, '$IMG'), (9, None),
        ])

    def test_quoted_mount_is_read(self):
        text = (
            "FROM node:24\n"
            "RUN --mount='from=alpine:3,target=/x' true\n"
            'RUN --mount=type=bind,"from=busybox:1",target=/m true\n'
        )
        self.assertEqual(images(text), [(1, 'node:24'), (2, 'alpine:3'), (3, 'busybox:1')])

    def test_stage_named_with_a_variable_is_not_an_image(self):
        text = (
            'ARG TARGETARCH\nFROM dhi.io/go:1 AS build-amd64\nFROM build-${TARGETARCH}\n'
            'FROM ${TARGETARCH}-amd64\nFROM other-${TARGETARCH}\nFROM $TARGETARCH\n'
        )
        self.assertEqual(images(text), [
            (2, 'dhi.io/go:1'), (4, '${TARGETARCH}-amd64'), (5, 'other-${TARGETARCH}'), (6, '$TARGETARCH'),
        ])

    def test_text_that_cannot_name_a_stage_is_still_an_image(self):
        text = 'FROM dhi.io/go:1 AS build-amd64\nFROM build-${A}.evil.io/nginx:${T}\nFROM s${X}\nFROM build-${A}:1\n'
        self.assertEqual(images(text), [
            (1, 'dhi.io/go:1'), (2, 'build-${A}.evil.io/nginx:${T}'), (3, 's${X}'), (4, 'build-${A}:1'),
        ])

    def test_many_stages_are_read_quickly(self):
        text = 'ARG X\n' + ''.join(f'FROM a$X AS q{n}\n' for n in range(20000))
        self.assertEqual(len(images(text)), 20000)

    def test_heredoc_body_is_not_read(self):
        text = 'FROM a\nRUN <<EOF\nFROM b\nEOF\nCOPY <<-"X" <<Y /tmp/ \\\n  /x\nFROM c\n\tX\nFROM d\nY\nRUN echo $((1<<2)) << z\nFROM e\n'
        self.assertEqual(images(text), [(1, 'a'), (12, 'e')])
        text = "FROM a\nRUN <<END-1.x 2<<'E F'\nFROM b\nEND-1.x\nFROM c\nE F\nFROM d\n"
        self.assertEqual(images(text), [(1, 'a'), (7, 'd')])

    def test_heredoc_ends_only_on_its_exact_name(self):
        text = 'FROM a\nCOPY <<EOF /doc\n  EOF\nEOF \n\tEOF\nFROM b\nEOF\nRUN <<-X\n  X\n\t\tX\r\nFROM c\n'
        self.assertEqual(images(text), [(1, 'a'), (11, 'c')])

    def test_text_that_only_looks_like_a_heredoc(self):
        text = 'FROM a\nLABEL x="1 <<EOF"\nENV y=1 <<EOF\nRUN echo "1 <<EOF" \'2 <<X\' "\\" <<Y"\nFROM b\n'
        self.assertEqual(images(text), [(1, 'a'), (5, 'b')])

    def test_quotes_and_escapes_are_read_quickly(self):
        for text in '"' + '\\' * 5000 + ' x', '"\\"' * 50000, "'\"" * 50000 + '<<E', '<<"' * 50000:
            self.assertEqual(images(f'FROM a\nRUN {text}\nFROM b\n'), [(1, 'a'), (3, 'b')])

    def test_continued_lines_and_comments_are_not_instructions(self):
        self.assertEqual(images('FROM a\nRUN psql -c "select 1 \\\nFROM users"\n# FROM b\n'), [(1, 'a')])

    def test_text_that_is_not_an_image_name_is_not_shown(self):
        text = 'FROM a`b\nFROM a|b\nFROM [x](y)\nFROM {{ item.image }}\nFROM a${b\n'
        self.assertEqual(images(text), [(n, None) for n in range(1, 6)])

    def test_long_text_is_not_shown_and_read_quickly(self):
        for text in '$aa' * 200 + '!', '${a:-' * 100000:
            self.assertEqual(images(f'ARG A={text}\nFROM {text}\nFROM $A\n'), [(2, None), (3, None)])
        grows = ''.join(f'ARG A{n}={"$A%d" % (n - 1) * 100}\n' for n in range(1, 30))
        self.assertEqual(images(f'ARG A0={"x" * 400}\n{grows}FROM $A29\n'), [(31, None)])

    def test_long_copy_and_mount_sources_are_not_shown(self):
        long = 'a' * (dhi_check.MAX_IMAGE + 1)
        text = f'FROM node:24\nCOPY --from={long} /a /b\nRUN --mount=from={long},target=/m true\n'
        self.assertEqual(images(text), [(1, 'node:24'), (2, None), (3, None)])

    def test_table_stays_within_the_comment_size(self):
        rows = ['> | ' + 'a' * 2000 + ' | `x` |'] * dhi_check.MAX_ROWS
        lines = dhi_check.table(rows)
        self.assertLessEqual(sum(map(len, lines)), dhi_check.MAX_TABLE + 200)
        self.assertIn(f'…and {len(rows) - 12} more.', lines[-2])
        self.assertIn('…and 1 more.', dhi_check.table(['> | a | `x` |'] * (dhi_check.MAX_ROWS + 1))[-2])
        self.assertEqual(len(dhi_check.table(['> | a | `x` |'] * 3)), 7)

    def test_dhi_images(self):
        for image in 'dhi.io/node:24', 'lidofinance/dhi-python:3', 'docker.io/lidofinance/dhi-node:24@sha256:ab':
            self.assertIs(dhi_check.is_dhi(image), True, image)
        for image in 'node:24', 'evil.io/dhi.io/node', 'docker.io/dhi.io/node', 'lidofinance/node':
            self.assertIs(dhi_check.is_dhi(image), False, image)

    def test_dhi_prefixes_match_the_release_check(self):
        self.assertEqual(dhi_check.DHI, DHI_PREFIXES)

    def test_image_with_a_build_time_variable(self):
        for image, dhi in (('dhi.io/node:${V}', True), ('node:${V}', False), ('ghcr.io/$NAME', False),
                           ('$BASE', None), ('${REGISTRY}/node:24', None), ('lidofinance/$NAME', None)):
            self.assertIs(dhi_check.is_dhi(image), dhi, image)

    def test_dockerfile_names(self):
        for name in ('Dockerfile', 'a/Dockerfile.k8s', 'a/Dockerfile-node', 'a/api.Dockerfile', 'api.dockerfile',
                     'dockerfile', 'Containerfile'):
            self.assertTrue(dhi_check.DOCKERFILE.search(name), name)
        for name in 'a/dockerfile.py', 'notDockerfile', 'Dockerfile/x':
            self.assertFalse(dhi_check.DOCKERFILE.search(name), name)


class MainTests(unittest.TestCase):
    def run_main(self, files, links=()):
        with tempfile.TemporaryDirectory() as temp:
            repo, comment = Path(temp, 'repo'), Path(temp, 'comment.md')
            repo.mkdir()
            Path(temp, 'outside').write_text('FROM secret\n')
            for name, text in files.items():
                (repo / name).write_text(text)
            for name in links:
                (repo / name).symlink_to('../outside')
            subprocess.run(['git', 'init', '-q'], cwd=repo, check=True)
            subprocess.run(['git', 'add', '-A'], cwd=repo, check=True)
            env = {'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_REPOSITORY': 'o/r',
                   'HEAD_SHA': 'abc', 'GITHUB_STEP_SUMMARY': str(Path(temp, 'summary'))}
            cwd = os.getcwd()
            os.chdir(repo)
            try:
                with mock.patch.dict(os.environ, env), mock.patch('builtins.print') as output:
                    dhi_check.main(str(comment))
            finally:
                os.chdir(cwd)
            return comment.read_text() if comment.exists() else None, [call.args[0] for call in output.call_args_list]

    def test_comment_lists_only_images_that_are_not_dhi(self):
        comment, output = self.run_main({'Dockerfile': 'FROM dhi.io/node:24 AS a\nFROM nginx:1\n', 'x|y.dockerfile': 'FROM go:1\n'})
        self.assertTrue(comment.startswith(dhi_check.MARKER))
        self.assertIn('[`Dockerfile:2`](https://github.com/o/r/blob/abc/Dockerfile#L2) | `nginx:1`', comment)
        self.assertIn('[`x?y.dockerfile:1`](https://github.com/o/r/blob/abc/x%7Cy.dockerfile#L1)', comment)
        self.assertNotIn('dhi.io', comment.replace('(`dhi.io/...`)', ''))
        self.assertIn('::warning file=Dockerfile,line=2,title=Not a DHI image::nginx:1', output)

    def test_image_set_at_build_time_gets_a_notice(self):
        comment, output = self.run_main({'Dockerfile': 'ARG BASE\nARG V\nFROM $BASE\nFROM node:$V\n'})
        self.assertEqual(output[0], '::notice file=Dockerfile,line=3,title=Base image set at build time::$BASE')
        warning, note = comment.split('> [!NOTE]')
        self.assertIn('| `node:$V` |', warning)
        self.assertIn('[`Dockerfile:3`](https://github.com/o/r/blob/abc/Dockerfile#L3) | `$BASE` |', note)

    def test_image_that_cannot_be_read_gets_a_warning(self):
        comment, output = self.run_main({'Dockerfile': 'FROM {{ item.image }}\n'})
        self.assertEqual(output, ['::warning file=Dockerfile,line=1,title=Base image not checked::'
                                  'The image text cannot be read'])
        self.assertIn('[`Dockerfile:1`](https://github.com/o/r/blob/abc/Dockerfile#L1) | cannot be read |', comment)
        self.assertNotIn('item.image', comment)

    def test_only_images_set_at_build_time_still_get_a_comment(self):
        comment, _ = self.run_main({'Dockerfile': 'ARG BASE\nFROM $BASE\n'})
        self.assertTrue(comment.startswith(dhi_check.MARKER + '\n> [!NOTE]'))
        self.assertNotIn('[!WARNING]', comment)

    def test_no_comment_when_every_image_is_dhi(self):
        self.assertEqual(self.run_main({'Dockerfile': 'FROM dhi.io/node:24\n'}), (None, []))

    def test_unreadable_file_does_not_hide_the_others(self):
        opened = open

        def fail_for_one(path, *args, **kwargs):
            if path == 'a.Dockerfile':
                raise PermissionError(path)
            return opened(path, *args, **kwargs)

        with mock.patch('builtins.open', fail_for_one):
            comment, output = self.run_main({'a.Dockerfile': 'FROM x:1\n', 'b.Dockerfile': 'FROM y:1\n'})
        self.assertIn('::notice::Skipped a.Dockerfile: PermissionError', output)
        self.assertIn('`y:1`', comment)
        self.assertNotIn('`x:1`', comment)

    def test_byte_order_mark_does_not_hide_the_first_line(self):
        _, output = self.run_main({'Dockerfile': '﻿FROM alpine:3.20\n'})
        self.assertEqual(output, ['::warning file=Dockerfile,line=1,title=Not a DHI image::alpine:3.20'])

    def test_no_findings_after_a_skipped_file_is_an_error(self):
        with mock.patch('builtins.open', side_effect=PermissionError), self.assertRaises(SystemExit) as exit:
            self.run_main({'Dockerfile': 'FROM x:1\n'})
        self.assertTrue(exit.exception.code)

    def test_symlink_is_not_read(self):
        self.assertEqual(self.run_main({}, links=['Dockerfile']), (None, []))


if __name__ == '__main__':
    unittest.main()
