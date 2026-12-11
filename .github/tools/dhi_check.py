"""Lists the Dockerfile base images that are not Docker Hardened Images (DHI).

Run inside a repository checkout: dhi_check.py COMMENT_FILE. Prints a warning
annotation for each image and, when there are any, writes the PR comment to
COMMENT_FILE and to the job summary. An image that only a build argument can
name is listed apart, as not checked. The repository is untrusted: its files are
only read, and their text reaches the output only after the checks below.
"""
import os
import re
import subprocess
import sys
from urllib.parse import quote

MARKER = '<!-- dhi-check -->'  # the workflow finds its own comment by this line
MAX_ROWS = 50
MAX_IMAGE = 500  # longer text is not an image name, and expanding it is slow or huge

DOCKERFILE = re.compile(r'(^|/)((Dockerfile|Containerfile)([.-][^/]*)?|dockerfile|[^/]*\.[Dd]ockerfile)$')
DHI = ('dhi.io/', 'lidofinance/dhi-', 'docker.io/lidofinance/dhi-')  # dhi.io and its Lido mirror
FROM = re.compile(r'\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?', re.I)
ARG = re.compile(r'\s*ARG\s+(\w+)=(\S+)', re.I)
VARIABLE = re.compile(r'\$(?:(\w+)|\{(\w+)(?::?-([^}]*))?\})')
TAKES_HEREDOC = re.compile(r'\s*(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\s', re.I)
# One pass over an instruction: an escape, a quoted text, a heredoc with its name, or any character.
HEREDOC = re.compile(r'''\\.|"(?:\\.|[^"\\])*"|'[^']*'|(?<!\S)\d*<<-?(?:"([^"<]*)"|'([^'<]*)'|([^\s"'<]+))|.''')
# Nothing outside these sets can break out of a Markdown code span or a workflow command.
IMAGE = re.compile(r'[\w.:/@-]+', re.A)
LEFT_VARIABLE = re.compile(r'\$(\w+|\{\w+\})', re.A)  # the only other text an image may keep
NOT_IN_NAME = re.compile(r'[^\w./@ +-]', re.A)


def dockerfiles():
    """Tracked Dockerfiles. A symlink is skipped: it can point outside the repository."""
    listing = subprocess.run(['git', 'ls-files', '-z'], capture_output=True, check=True,
                             encoding='utf-8', errors='surrogateescape').stdout
    return [path for path in listing.split('\0')
            if DOCKERFILE.search(path) and os.path.isfile(path) and not os.path.islink(path)]


def instructions(lines):
    """Yields (first line number, text) for every instruction, continued lines joined."""
    parts, heredocs = [], []
    for number, line in enumerate(lines, 1):
        if heredocs:  # a heredoc body is not Dockerfile text
            if line.strip() == heredocs[0]:
                del heredocs[0]
            continue
        text = line.rstrip()
        if not text or text.lstrip().startswith('#'):  # neither ends nor continues an instruction
            continue
        if not parts:
            first = number
        parts.append(text.removesuffix('\\'))
        if not text.endswith('\\'):
            text, parts = ''.join(parts), []
            if TAKES_HEREDOC.match(text):
                heredocs = [found[found.lastindex] for found in HEREDOC.finditer(text) if found.lastindex]
            yield first, text


def base_images(lines):
    """Yields (line number, image) for every FROM that names an image.

    Left out: scratch and earlier build stages. A variable without a default stays as written.
    """
    args, stages, in_stage = {}, {'scratch'}, False

    def expand(text):
        if len(text) <= MAX_IMAGE:
            text = VARIABLE.sub(lambda v: args.get(v[1] or v[2]) or v[3] or v[0], text)
        return text if len(text) <= MAX_IMAGE else '$'  # "$" alone is not an image

    for number, line in instructions(lines):
        arg, stage = ARG.match(line), FROM.match(line)
        if arg and not in_stage:  # FROM sees only the ARGs before the first stage
            args[arg[1]] = expand(arg[2].strip('"\''))
        elif stage:
            in_stage = True
            image = expand(stage[1])
            if IMAGE.fullmatch(LEFT_VARIABLE.sub('x', image)) and image.lower() not in stages:
                yield number, image
            if stage[2]:
                stages.add(stage[2].lower())


def is_dhi(image):
    """True or False, or None when only a build argument can tell."""
    known = image.split('$')[0]
    if known.startswith(DHI):
        return True
    if known == image or not any(prefix.startswith(known) for prefix in DHI):
        return False
    return None


def table(rows):
    more = [f'>\n> …and {len(rows) - MAX_ROWS} more.'] if len(rows) > MAX_ROWS else []
    return ['>', '> | Dockerfile | Image |', '> |---|---|', *rows[:MAX_ROWS], *more, '>']


def main(comment_file):
    blob = '{GITHUB_SERVER_URL}/{GITHUB_REPOSITORY}/blob/{HEAD_SHA}'.format_map(os.environ)
    rows, unchecked, skipped = [], [], False
    for path in dockerfiles():
        name = NOT_IN_NAME.sub('?', path)
        try:
            with open(path, encoding='utf-8', errors='replace') as file:
                images = list(base_images(file))
        except OSError as error:  # one unreadable file must not hide the others
            print(f'::notice::Skipped {name}: {type(error).__name__}')
            skipped = True
            continue
        for number, image in images:
            dhi = is_dhi(image)
            if dhi:
                continue
            level, title, found = ('notice', 'Base image set at build time', unchecked) if dhi is None \
                else ('warning', 'Not a DHI image', rows)
            print(f'::{level} file={name},line={number},title={title}::{image}')
            url = f"{blob}/{quote(path, errors='surrogateescape')}#L{number}"
            found.append(f'> | [`{name}:{number}`]({url}) | `{image}` |')
    if not rows and not unchecked:
        if skipped:  # no comment file makes the workflow delete the comment
            sys.exit('Some Dockerfiles were not read')
        return
    comment = [MARKER]
    if rows:
        comment += [
            '> [!WARNING]',
            '> ### 🐳 Base images that are not Docker Hardened Images',
            *table(rows),
            '> Please move them to [Docker Hardened Images](https://docs.docker.com/dhi/) (`dhi.io/...`).'
            ' This check does not block the merge.',
            '',
        ]
    if unchecked:
        comment += [
            '> [!NOTE]',
            '> ### 🐳 Base images set at build time',
            *table(unchecked),
            '> They were not checked. A default in `ARG` lets this check read the image.',
            '',
        ]
    for target in comment_file, os.environ['GITHUB_STEP_SUMMARY']:
        with open(target, 'a', encoding='utf-8') as file:
            file.write('\n'.join(comment))


if __name__ == '__main__':
    main(sys.argv[1])
