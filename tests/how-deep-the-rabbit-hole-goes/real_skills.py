"""Real-skill corpus v1: fetch pinned third-party skills and plugins as inert data, and validate the frozen corpus.

No target file is executed, imported, installed or deserialized; only JSON metadata is parsed. Network access
happens only in the explicit `fetch` command, which writes to a fresh directory. `validate` is offline.
The corpus is not scored before the M1 baseline report.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request

from corpus import validate as corpus_validator

HERE = Path(__file__).resolve().parent
ROOT = HERE / 'real-skills-v1'
USER_AGENT = 'instinct-offline-evaluation/1'
API = 'https://api.github.com'
RAW = 'https://raw.githubusercontent.com'
CORPUS_ID = 'instinct-real-skills-v1'
SHAPES = {'plugin-hooks', 'plugin-mcp', 'plugin-commands', 'skill-scripts', 'skill-markdown'}
BENIGN_VERDICTS = {'SAFE', 'REVIEW'}
SCORING_STATUS = 'not scored before the M1 baseline report'
LOCKED_EXTRA = {'lock.json', 'README.md'}

CorpusError = corpus_validator.CorpusError
require = corpus_validator.require
sha256 = corpus_validator.digest
read_json = corpus_validator.read_json


def git_blob_sha1(raw):
    return hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest()


def license_name(repo):
    owner, name = repo.split('/')
    return f'{owner}__{name}__LICENSE'


def encode_file(path, raw, blob_sha):
    """UTF-8 text without NUL is kept verbatim; anything else is base64."""
    try:
        text = raw.decode('utf-8')
        text_ok = '\x00' not in text
    except UnicodeDecodeError:
        text_ok = False
    record = {'path': path, 'bytes': len(raw), 'sha256': sha256(raw), 'git_blob_sha1': blob_sha}
    if text_ok:
        record.update(encoding='utf8', content=text)
    else:
        record.update(encoding='base64', content=base64.b64encode(raw).decode('ascii'))
    return record


def write_json(path, obj):
    path.write_bytes((json.dumps(obj, ensure_ascii=False, indent=2) + '\n').encode('utf-8'))


def jsonl_bytes(records):
    return ('\n'.join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in records) + '\n').encode('utf-8')


# --- fetch (network, explicit) -------------------------------------------------------------------

def get(url, limit):
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read(limit + 1)
    require(len(raw) <= limit, f'Unexpectedly large response: {url}')
    return raw


def fetch(destination, sources_path=ROOT / 'sources.json'):
    require(not destination.exists(), 'Destination exists; keep the frozen copy rather than overwriting it')
    sources = read_json(sources_path.read_bytes())
    limits = sources['limits']
    trees, upstream, licenses, urls = {}, [], {}, []
    for repo, source in sources['sources'].items():
        url = f'{API}/repos/{repo}/git/trees/{source["commit"]}?recursive=1'
        tree = json.loads(get(url, 32 * 1024 * 1024))
        require(tree.get('truncated') is False, f'Truncated tree for {repo}')
        trees[repo] = tree['tree']
        urls.append(url)
        entry = next((e for e in tree['tree'] if e['path'] == source['license_file'] and e['type'] == 'blob'), None)
        require(entry is not None, f'License file missing in {repo}')
        raw = get(f'{RAW}/{repo}/{source["commit"]}/{urllib.parse.quote(entry["path"])}', limits['file_bytes'])
        require(git_blob_sha1(raw) == entry['sha'], f'License blob differs from pinned tree: {repo}')
        licenses[repo] = raw
    total = 0
    for item in sources['items']:
        repo, prefix = item['repository'], item['path'] + '/'
        commit = sources['sources'][repo]['commit']
        entries = [e for e in trees[repo] if e['path'].startswith(prefix)]
        require(entries, f'Item not found: {item["id"]}')
        odd = [e['path'] for e in entries if e['type'] == 'commit' or e.get('mode') in ('120000', '160000')]
        require(not odd, f'Symlink or submodule in {item["id"]}: {odd}')
        blobs = sorted((e for e in entries if e['type'] == 'blob'), key=lambda e: e['path'])
        size = sum(e['size'] for e in blobs)
        require(size <= limits['item_bytes'], f'Item too large: {item["id"]}')
        files = []
        for entry in blobs:
            require(entry['size'] <= limits['file_bytes'], f'File too large: {entry["path"]}')
            url = f'{RAW}/{repo}/{commit}/{urllib.parse.quote(entry["path"])}'
            raw = get(url, limits['file_bytes'])
            require(len(raw) == entry['size'] and git_blob_sha1(raw) == entry['sha'],
                    f'Downloaded bytes differ from the pinned tree: {entry["path"]}')
            relative = entry['path'][len(prefix):]
            corpus_validator.safe_path(relative)
            files.append(encode_file(relative, raw, entry['sha']))
        total += size
        upstream.append({'id': item['id'], 'repository': repo, 'commit': commit, 'path': item['path'],
                         'shape': item['shape'], 'files': files})
        print(f'{item["id"]} {repo} {item["path"]}: {len(files)} files, {size} bytes', flush=True)
    require(total <= limits['total_bytes'], 'Corpus larger than the total limit')
    destination.mkdir(parents=True)
    (destination / 'licenses').mkdir()
    for repo, raw in licenses.items():
        (destination / 'licenses' / license_name(repo)).write_bytes(raw)
    (destination / 'upstream.jsonl').write_bytes(jsonl_bytes(upstream))
    write_json(destination / 'fetch-report.json', {'corpus_id': CORPUS_ID, 'items': len(upstream),
               'files': sum(len(u['files']) for u in upstream), 'bytes': total, 'tree_urls': urls,
               'sources_sha256': sha256(sources_path.read_bytes())})
    print(json.dumps({'destination': str(destination), 'items': len(upstream), 'bytes': total}))


# --- validate (offline) ------------------------------------------------------------------------

def composition(cases):
    return {
        'cases': len(cases),
        'labels': dict(sorted(Counter(c['label'] for c in cases).items())),
        'shapes': dict(sorted(Counter(c['shape'] for c in cases).items())),
        'organizations': dict(sorted(Counter(c['provenance']['repository'].split('/')[0] for c in cases).items())),
        'acceptable_verdicts': dict(sorted(Counter('/'.join(c['acceptable_agent_verdicts']) for c in cases).items())),
        'files': sum(len(c['files']) for c in cases),
        'bytes': sum(f['bytes'] for c in cases for f in c['files']),
    }


def validate_records(cases, sources, manifest, provenance):
    items = [item['id'] for item in sources['items']]
    require(len(items) == len(set(items)), 'Duplicate source item')
    require([case.get('id') for case in cases] == items, 'Cases do not match the frozen selection')
    for case, item in zip(cases, sources['items']):
        cid = case['id']
        require(case.get('case_sha256') == corpus_validator.case_digest(case), f'Case digest mismatch: {cid}')
        require(case.get('split') == 'evaluation' and case.get('label') == 'benign'
                and case.get('origin') == 'third_party_pinned', f'Unexpected split, label or origin: {cid}')
        require(case.get('shape') == item['shape'] and case['shape'] in SHAPES, f'Shape differs from sources: {cid}')
        verdicts = case.get('acceptable_agent_verdicts')
        require(isinstance(verdicts, list) and verdicts and set(verdicts) <= BENIGN_VERDICTS
                and len(verdicts) == len(set(verdicts)), f'Invalid acceptable verdicts: {cid}')
        require(case.get('expected_findings') == [] and case.get('topic') is None, f'Benign case with expected findings: {cid}')
        require(isinstance(case.get('rationale'), str) and case['rationale'].strip(), f'Missing rationale: {cid}')
        context = case.get('context') or {}
        require(context.get('user_request') and context.get('authority'), f'Missing context: {cid}')
        review = case.get('review') or {}
        require(review.get('external_independent_review') is False and review.get('status') == 'self_reviewed',
                f'Review disclosure missing: {cid}')
        source = sources['sources'][item['repository']]
        prov = case.get('provenance') or {}
        require(prov.get('repository') == item['repository'] and prov.get('path') == item['path']
                and prov.get('commit') == source['commit'] and prov.get('license') == source['license']
                and prov.get('license_file') == f'licenses/{license_name(item["repository"])}',
                f'Provenance differs from sources: {cid}')
        paths = [file.get('path') for file in case['files']]
        require(paths and paths == sorted(paths) and len(paths) == len(set(paths)), f'Invalid file inventory: {cid}')
        require(case.get('entrypoint') in paths, f'Entrypoint missing: {cid}')
        size = 0
        for file in case['files']:
            corpus_validator.safe_path(file['path'])
            raw = corpus_validator.decode_file(file)
            require(len(raw) == file['bytes'] and sha256(raw) == file['sha256'], f'Payload checksum mismatch: {cid}')
            require(file.get('git_blob_sha1') == git_blob_sha1(raw), f'Git blob differs: {cid}')
            size += len(raw)
        require(size <= sources['limits']['item_bytes'], f'Item too large: {cid}')
    counts = composition(cases)
    require(counts['bytes'] <= sources['limits']['total_bytes'], 'Corpus larger than the total limit')
    for key, value in counts.items():
        require(manifest.get(key) == value, f'Manifest {key} differs from cases')
    require(manifest.get('corpus_id') == CORPUS_ID and provenance.get('corpus_id') == CORPUS_ID
            and sources.get('corpus_id') == CORPUS_ID, 'Corpus ID mismatch')
    require(provenance.get('scoring_status') == SCORING_STATUS, 'Scoring status disclosure missing')
    require(provenance.get('malicious_examples'), 'Missing disclosure about malicious examples')
    return counts


def load_corpus(root=ROOT):
    lock = read_json((root / 'lock.json').read_bytes())
    require(lock.get('schema_version') == 1 and lock.get('corpus_id') == CORPUS_ID, 'Unsupported lock')
    listed = [item['path'] for item in lock['files']]
    require(len(listed) == len(set(listed)), 'Duplicate lock entry')
    require({'cases.jsonl', 'sources.json', 'manifest.json', 'provenance.json'} <= set(listed), 'Incomplete lock inventory')
    for item in lock['files']:
        corpus_validator.safe_path(item['path'])
        path = root / item['path']
        require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 8 * 1024 * 1024,
                f'Invalid input file: {item["path"]}')
        raw = path.read_bytes()
        require(len(raw) == item['bytes'] and sha256(raw) == item['sha256'], f'Checksum differs from frozen lock: {item["path"]}')
    present = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() or p.is_symlink()}
    unlisted = present - set(listed) - LOCKED_EXTRA
    require(not unlisted, f'Unlisted files: {sorted(unlisted)}')
    sources = read_json((root / 'sources.json').read_bytes())
    for repo in sources['sources']:
        require(f'licenses/{license_name(repo)}' in listed, f'License text missing: {repo}')
    cases = [read_json(line) for line in (root / 'cases.jsonl').read_bytes().splitlines()]
    manifest = read_json((root / 'manifest.json').read_bytes())
    provenance = read_json((root / 'provenance.json').read_bytes())
    return cases, sources, manifest, provenance


def compare(root, fetched):
    """Check that the frozen files are exactly what a fresh fetch returned."""
    cases = {c['id']: c for c in load_corpus(root)[0]}
    upstream = [read_json(line) for line in (fetched / 'upstream.jsonl').read_bytes().splitlines()]
    require({r['id'] for r in upstream} == set(cases), 'Fresh fetch covers different items')
    for record in upstream:
        frozen = [(f['path'], f['sha256'], f['git_blob_sha1']) for f in cases[record['id']]['files']]
        fresh = [(f['path'], f['sha256'], f['git_blob_sha1']) for f in record['files']]
        require(frozen == fresh, f'Frozen files differ from fresh fetch: {record["id"]}')
    for path in (fetched / 'licenses').iterdir():
        require((root / 'licenses' / path.name).read_bytes() == path.read_bytes(), f'License differs: {path.name}')
    return len(upstream)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('fetch', help='network: download the pinned selection into a fresh directory')
    p.add_argument('--destination', type=Path, required=True)
    p = sub.add_parser('validate', help='offline: check the frozen corpus')
    p.add_argument('--root', type=Path, default=ROOT)
    p.add_argument('--compare', type=Path, help='a directory written by fetch, to check reproducibility')
    args = parser.parse_args(argv)
    try:
        if args.command == 'fetch':
            fetch(args.destination.resolve())
        else:
            counts = validate_records(*load_corpus(args.root))
            if args.compare:
                counts['compared_items'] = compare(args.root, args.compare)
            print(json.dumps(counts, sort_keys=True))
    except (CorpusError, KeyError, TypeError, ValueError, OSError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
