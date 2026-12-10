"""Lists the Dockerfile base images that are not Docker Hardened Images (DHI).

Run inside a repository checkout: dhi_check.py COMMENT_FILE. Prints a warning
annotation for each image and, when there are any, writes the PR comment to
COMMENT_FILE and to the job summary. The repository is untrusted: its files are
only read, and their text reaches the output only after the checks below.
"""
import os
import re
import subprocess
import sys
from urllib.parse import quote

MARKER = '<!-- dhi-check -->'  # the workflow finds its own comment by this line
MAX_ROWS = 50

DOCKERFILE = re.compile(r'(^|/)(Dockerfile(\.[^/]*)?|dockerfile|[^/]*\.[Dd]ockerfile)$')
DHI = re.compile(r'dhi\.io/|(docker\.io/)?lidofinance/dhi-')
FROM = re.compile(r'\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?', re.I)
ARG = re.compile(r'\s*ARG\s+(\w+)=(\S+)', re.I)
VARIABLE = re.compile(r'\$(?:(\w+)|\{(\w+)(?::?-([^}]*))?\})')
# Nothing outside these sets can break out of a Markdown code span or a workflow command.
IMAGE = re.compile(r'[\w.:/@-]+', re.A)
NOT_IN_NAME = re.compile(r'[^\w./@ +-]', re.A)


def dockerfiles():
    """Tracked Dockerfiles. A symlink is skipped: it can point outside the repository."""
    listing = subprocess.run(['git', 'ls-files', '-z'], capture_output=True, check=True,
                             encoding='utf-8', errors='surrogateescape').stdout
    return [path for path in listing.split('\0')
            if DOCKERFILE.search(path) and os.path.isfile(path) and not os.path.islink(path)]


def base_images(lines):
    """Yields (line number, image) for every FROM that names an image.

    Left out: scratch, earlier build stages, and images that need an ARG with no default.
    """
    args, stages, in_stage, continues = {}, {'scratch'}, False, False

    def expand(text):
        # An unknown variable becomes "$", which IMAGE does not accept.
        return VARIABLE.sub(lambda v: args.get(v[1] or v[2]) or v[3] or '$', text)

    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith('#'):  # a comment does not end or continue an instruction
            continue
        continuation, continues = continues, line.rstrip().endswith('\\')
        if continuation:  # the rest of a multi-line instruction, for example RUN
            continue
        arg, stage = ARG.match(line), FROM.match(line)
        if arg and not in_stage:  # FROM sees only the ARGs before the first stage
            args[arg[1]] = expand(arg[2].strip('"\''))
        elif stage:
            in_stage = True
            image = expand(stage[1])
            if IMAGE.fullmatch(image) and image.lower() not in stages:
                yield number, image
            if stage[2]:
                stages.add(stage[2].lower())


def main(comment_file):
    blob = '{GITHUB_SERVER_URL}/{GITHUB_REPOSITORY}/blob/{HEAD_SHA}'.format_map(os.environ)
    rows = []
    for path in dockerfiles():
        name = NOT_IN_NAME.sub('?', path)
        try:
            with open(path, encoding='utf-8', errors='replace') as file:
                images = list(base_images(file))
        except OSError as error:  # one unreadable file must not hide the others
            print(f'::notice::Skipped {name}: {type(error).__name__}')
            continue
        for number, image in images:
            if DHI.match(image):
                continue
            print(f'::warning file={name},line={number},title=Not a DHI image::{image}')
            url = f"{blob}/{quote(path, errors='surrogateescape')}#L{number}"
            rows.append(f'> | [`{name}:{number}`]({url}) | `{image}` |')
    if not rows:
        return
    comment = '\n'.join([
        MARKER,
        '> [!WARNING]',
        '> ### 🐳 Base images that are not Docker Hardened Images',
        '>',
        '> | Dockerfile | Image |',
        '> |---|---|',
        *rows[:MAX_ROWS],
        *([f'>\n> …and {len(rows) - MAX_ROWS} more.'] if len(rows) > MAX_ROWS else []),
        '>',
        '> Please move them to [Docker Hardened Images](https://docs.docker.com/dhi/) (`dhi.io/...`).'
        ' This check does not block the merge.',
        '',
    ])
    for target in comment_file, os.environ['GITHUB_STEP_SUMMARY']:
        with open(target, 'a', encoding='utf-8') as file:
            file.write(comment)


if __name__ == '__main__':
    main(sys.argv[1])
