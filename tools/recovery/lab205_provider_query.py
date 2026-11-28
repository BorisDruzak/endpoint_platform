"""Render the read-only VM498 receipt query for a reviewed Lab guest artifact."""
import argparse
from pathlib import Path
import re
from uuid import UUID, uuid5


BASE_SCOPE = {
    'Assignment': 'c2153a16-af63-41c2-905b-62f751452f31',
    'Attempt': '4919d033-95fc-434f-8e43-ed0623e9aaba',
    'Operation': '626f49da-7be0-42fc-b983-8777fe7fe08f',
}
EVENT_NAMESPACE = UUID('847e53a8-25cd-47b4-832c-34b203231aed')


def render(artifact: Path) -> str:
    # Inspect the static build. Nothing from the guest script is executed.
    lines = artifact.read_text(encoding='utf-8-sig')
    replacements = {}
    for name, original in BASE_SCOPE.items():
        values = re.findall(rf"^\$script:Lab205{name}='([^']*)'$", lines, re.MULTILINE)
        if len(values) != 1:
            raise ValueError(f'Expected one sealed Lab {name}')
        parsed = UUID(values[0])
        if not parsed.int or str(parsed) != values[0]:
            raise ValueError(f'Invalid Lab {name}')
        replacements[original] = str(parsed)
    original_operation = BASE_SCOPE['Operation']
    event = uuid5(EVENT_NAMESPACE, original_operation + ':installed')
    replacements[str(event)] = str(uuid5(EVENT_NAMESPACE, replacements[original_operation] + ':installed'))
    template = Path(__file__).with_name('verify_lab497_provider.sql').read_text(encoding='utf-8')
    if any(template.count(value) != 1 for value in replacements):
        raise ValueError('Receipt query scope differs from the checked template')
    return re.sub('|'.join(replacements), lambda match: replacements[match.group()], template)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact', type=Path, help='signed guest script used for this attempt')
    args = parser.parse_args()
    try:
        print(render(args.artifact), end='')
    except (OSError, ValueError) as exc:
        parser.exit(2, f'Cannot render Lab query: {exc}\n')
