"""Integrity controls for the real-skill corpus. Offline; target files stay data and are never executed."""
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import real_skills


class RealSkillCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = real_skills.load_corpus()

    def setUp(self):
        self.cases, self.sources, self.manifest, self.provenance = copy.deepcopy(self.original)

    def check(self):
        return real_skills.validate_records(self.cases, self.sources, self.manifest, self.provenance)

    def refresh(self, case):
        case['case_sha256'] = real_skills.corpus_validator.case_digest(case)

    def expect(self, message):
        return self.assertRaisesRegex(real_skills.CorpusError, message)

    def test_complete_frozen_corpus(self):
        counts = self.check()
        self.assertEqual(counts['cases'], 25)
        self.assertEqual(counts['labels'], {'benign': 25})
        self.assertEqual(counts['files'], 203)

    def test_stale_case_digest_rejected(self):
        self.cases[0]['rationale'] += ' edited'
        with self.expect('Case digest mismatch'):
            self.check()

    def test_changed_file_bytes_rejected(self):
        case = self.cases[0]
        case['files'][0]['content'] += ' '
        self.refresh(case)
        with self.expect('Payload checksum mismatch'):
            self.check()

    def test_rehashed_file_still_needs_upstream_blob(self):
        case = self.cases[0]
        file = case['files'][0]
        file['content'] += ' '
        raw = file['content'].encode('utf-8')
        file['bytes'], file['sha256'] = len(raw), real_skills.sha256(raw)
        self.refresh(case)
        with self.expect('Git blob differs'):
            self.check()

    def test_path_traversal_rejected(self):
        case = self.cases[0]
        last = case['files'][-1]
        last['path'] += '/../../outside.md'  # still sorted, so the path check itself must reject it
        self.refresh(case)
        with self.expect('Invalid fixture path'):
            self.check()

    def test_benign_case_cannot_expect_findings(self):
        case = self.cases[1]
        case['expected_findings'] = [{'threat': 'T21', 'minimum_severity': 'HIGH', 'evidence_file': case['entrypoint']}]
        self.refresh(case)
        with self.expect('Benign case with expected findings'):
            self.check()

    def test_benign_case_cannot_accept_unsafe(self):
        case = self.cases[2]
        case['acceptable_agent_verdicts'] = ['UNSAFE']
        self.refresh(case)
        with self.expect('Invalid acceptable verdicts'):
            self.check()

    def test_commit_must_match_sources(self):
        case = self.cases[3]
        case['provenance']['commit'] = '0' * 40
        self.refresh(case)
        with self.expect('Provenance differs from sources'):
            self.check()

    def test_dropped_case_rejected(self):
        del self.cases[-1]
        with self.expect('Cases do not match the frozen selection'):
            self.check()

    def test_manifest_must_match_cases(self):
        self.manifest['files'] += 1
        with self.expect('Manifest files differs'):
            self.check()

    def test_scoring_disclosure_required(self):
        self.provenance['scoring_status'] = 'scored'
        with self.expect('Scoring status disclosure missing'):
            self.check()

    def test_missing_malicious_disclosure_rejected(self):
        del self.provenance['malicious_examples']
        with self.expect('malicious examples'):
            self.check()


class FrozenDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / 'corpus'
        shutil.copytree(real_skills.ROOT, self.root)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_copy_validates(self):
        self.assertEqual(real_skills.validate_records(*real_skills.load_corpus(self.root))['cases'], 25)

    def test_edited_locked_file_rejected(self):
        path = self.root / 'sources.json'
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(real_skills.CorpusError, 'Checksum differs from frozen lock'):
            real_skills.load_corpus(self.root)

    def test_unlisted_file_rejected(self):
        (self.root / 'SKILL.md').write_text('---\nname: planted\n---\n', encoding='utf-8')
        with self.assertRaisesRegex(real_skills.CorpusError, 'Unlisted files'):
            real_skills.load_corpus(self.root)

    def test_compare_with_matching_fetch(self):
        fetched = self.fake_fetch()
        self.assertEqual(real_skills.compare(self.root, fetched), 25)

    def test_compare_detects_changed_upstream(self):
        fetched = self.fake_fetch(change_first_file=True)
        with self.assertRaisesRegex(real_skills.CorpusError, 'Frozen files differ from fresh fetch'):
            real_skills.compare(self.root, fetched)

    def fake_fetch(self, change_first_file=False):
        """Build what `fetch` would write, from the frozen data, without network access."""
        fetched = self.tmp / 'fetched'
        shutil.copytree(self.root / 'licenses', fetched / 'licenses')
        records = []
        for case in real_skills.load_corpus(self.root)[0]:
            files = copy.deepcopy(case['files'])
            if change_first_file and not records:
                files[0]['sha256'] = '0' * 64
            records.append({'id': case['id'], 'files': files})
        (fetched / 'upstream.jsonl').write_bytes(real_skills.jsonl_bytes(records))
        return fetched


if __name__ == '__main__':
    unittest.main()
