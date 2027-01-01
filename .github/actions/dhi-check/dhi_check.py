"""Lists the Dockerfile base images that are not Docker Hardened Images (DHI).

Run inside a repository checkout: dhi_check.py COMMENT_FILE. Prints a warning
annotation for each image and, when there are any, writes the PR comment to
COMMENT_FILE and to the job summary. An image that only a build argument can
name, or whose text cannot be read, is listed apart, as not checked. The
repository is untrusted: its files are only read, and their text reaches the
output only after the checks below.
"""
# Standard library only: -I keeps this directory off the import path.
import os
import re
import subprocess
import sys
from urllib.parse import quote

MARKER = '<!-- dhi-check -->'  # the workflow finds its own comment by this line
MAX_ROWS = 50
MAX_TABLE = 25000  # characters: two tables stay under the size GitHub allows for a comment
MAX_IMAGE = 500  # longer text is not an image name, and expanding it is slow or huge
MAX_STAGES = 100  # no real Dockerfile has more named stages; keeps the comparison with them fast

DOCKERFILE = re.compile(r'(^|/)((Dockerfile|Containerfile)([.-][^/]*)?|dockerfile|[^/]*\.[Dd]ockerfile)$')
DHI = ('dhi.io/', 'lidofinance/dhi-', 'docker.io/lidofinance/dhi-')  # dhi.io and its Lido mirror
FROM = re.compile(r'\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?', re.I)
ARG = re.compile(r'\s*ARG\s+(\w+)=(\S+)', re.I)
VARIABLE = re.compile(r'\$(?:(\w+)|\{(\w+)(?::?-([^}]*))?\})')
# The leading flags of COPY, ADD and RUN, and the images they read.
FLAGS = re.compile(r'\s*(COPY|ADD|RUN)((?:\s+--\S+)+)', re.I)
COPY_FROM = re.compile(r'(?<!\S)--from=(\S+)', re.I)
MOUNT_FROM = re.compile(r'''(?<!\S)--mount=["']?(?:\S*,)?["']?from=([^\s,]+)''', re.I)
TAKES_HEREDOC = re.compile(r'\s*(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\s', re.I)
# One pass over an instruction: an escape, a quoted text, a heredoc with its name, or any character.
HEREDOC = re.compile(r'''\\.|"(?:\\.|[^"\\])*"|'[^']*'|(?<!\S)\d*<<(-?)(?:"([^"<]*)"|'([^'<]*)'|([^\s"'<]+))|.''')
# Nothing outside these sets can break out of a Markdown code span or a workflow command.
IMAGE = re.compile(r'[\w.:/@-]+', re.A)
LEFT_VARIABLE = re.compile(r'\$(?:\w+|\{\w+\})', re.A)  # the only other text an image may keep
STAGE_NAME = re.compile(r'[a-z0-9_.-]+')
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
            name, strip_tabs = heredocs[0]
            end = line.rstrip('\r\n')
            if (end.lstrip('\t') if strip_tabs else end) == name:  # as BuildKit ends a heredoc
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
                heredocs = [(found[found.lastindex], found[1] == '-')
                             for found in HEREDOC.finditer(text) if found.lastindex]
            yield first, text


def base_images(lines):
    """Yields (line number, image) for every FROM, COPY --from and RUN --mount from= that names an image.

    Left out: scratch, earlier build stages and stage numbers. A variable without a default stays
    as written; outside FROM, variables are not expanded.
    The image is None when its text cannot be read.
    """
    args, stages, in_stage = {}, {'scratch'}, False

    def expand(text):
        if len(text) <= MAX_IMAGE:
            text = VARIABLE.sub(lambda v: args.get(v[1] or v[2]) or v[3] or v[0], text)
        return text if len(text) <= MAX_IMAGE else '$'  # "$" alone is not an image

    def readable(image):
        return image if len(image) <= MAX_IMAGE and IMAGE.fullmatch(LEFT_VARIABLE.sub('x', image)) else None

    def names_stage(image):
        """True for a name such as build-${TARGETARCH} when a stage such as build-amd64 exists."""
        parts = LEFT_VARIABLE.split(image.lower())
        first, last = parts[0], parts[-1]
        # The text must start as the stage name does, and hold nothing a stage name cannot.
        if len(parts) == 1 or not first or not STAGE_NAME.fullmatch(''.join(parts)) or len(stages) > MAX_STAGES:
            return False
        return any(
            len(name) >= len(first) + len(last) and name.startswith(first) and name.endswith(last)
            for name in stages if name != 'scratch')

    for number, line in instructions(lines):
        arg, stage = ARG.match(line), FROM.match(line)
        if arg and not in_stage:  # FROM sees only the ARGs before the first stage
            args[arg[1]] = expand(arg[2].strip('"\''))
        elif stage:
            in_stage = True
            image = expand(stage[1])
            if image.lower() not in stages and not names_stage(image):
                yield number, readable(image)
            if stage[2]:
                stages.add(stage[2].lower())
        elif in_stage and (flags := FLAGS.match(line)):
            for image in (MOUNT_FROM if flags[1].upper() == 'RUN' else COPY_FROM).findall(flags[2]):
                image = image.strip('"\'')
                if image.lower() not in stages and not image.isdecimal():
                    yield number, readable(image)


def is_dhi(image):
    """True or False, or None when only a build argument can tell."""
    known = image.split('$')[0]
    if known.startswith(DHI):
        return True
    if known == image or not any(prefix.startswith(known) for prefix in DHI):
        return False
    return None


def table(rows):
    shown = rows[:MAX_ROWS]
    while sum(map(len, shown)) > MAX_TABLE:
        shown.pop()
    more = [f'>\n> …and {len(rows) - len(shown)} more.'] if len(rows) > len(shown) else []
    return ['>', '> | Dockerfile | Image |', '> |---|---|', *shown, *more, '>']


def main(comment_file):
    blob = '{GITHUB_SERVER_URL}/{GITHUB_REPOSITORY}/blob/{HEAD_SHA}'.format_map(os.environ)
    rows, unchecked, skipped = [], [], False
    for path in dockerfiles():
        name = NOT_IN_NAME.sub('?', path)
        try:
            with open(path, encoding='utf-8-sig', errors='replace') as file:  # as BuildKit, without a BOM
                images = list(base_images(file))
        except OSError as error:  # one unreadable file must not hide the others
            print(f'::notice::Skipped {name}: {type(error).__name__}')
            skipped = True
            continue
        for number, image in images:
            if image is None:
                level, title, found = 'warning', 'Base image not checked', unchecked
            elif (dhi := is_dhi(image)) is None:
                level, title, found = 'notice', 'Base image set at build time', unchecked
            elif dhi:
                continue
            else:
                level, title, found = 'warning', 'Not a DHI image', rows
            print(f'::{level} file={name},line={number},title={title}::{image or "The image text cannot be read"}')
            url = f"{blob}/{quote(path, errors='surrogateescape')}#L{number}"
            cell = f'`{image}`' if image else 'cannot be read'
            found.append(f'> | [`{name}:{number}`]({url}) | {cell} |')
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
            '> ### 🐳 Base images that were not checked',
            *table(unchecked),
            '> They are set at build time or their text cannot be read.'
            ' A default in `ARG` lets this check read an image set at build time.',
            '',
        ]
    for target in comment_file, os.environ['GITHUB_STEP_SUMMARY']:
        with open(target, 'a', encoding='utf-8') as file:
            file.write('\n'.join(comment))


if __name__ == '__main__':
    main(sys.argv[1])
