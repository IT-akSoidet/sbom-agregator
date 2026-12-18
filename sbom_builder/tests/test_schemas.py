"""Pinned offline schemas validate shape, with explicit semantic checks."""
import json
import unittest
from dataclasses import replace
from pathlib import Path

import jsonschema

from sbom_builder.model import Assertion, Component, Coverage, InputFile, SourceLocator, Status
from sbom_builder.validation import ValidationError, _validate, validate_document, validate_model, validate_record
from sbom_builder.tests.test_models import DIGEST, STAMP, samples


class SchemaTests(unittest.TestCase):
    def test_all_pinned_schemas_are_valid_draft_2020_12(self):
        paths = list((Path(__file__).parents[1] / 'schemas').glob('*.schema.json'))
        self.assertEqual(len(paths), 7)
        for path in paths:
            with self.subTest(schema=path.name):
                jsonschema.Draft202012Validator.check_schema(json.loads(path.read_text()))

    def test_run_manifest_and_command_validate(self):
        values = samples()
        validate_document(values['RunContext'].to_dict(), 'run')
        validate_document({'schema_version': 1, 'run_id': 'run-1',
                           'inputs': [values['InputFile'].to_dict()]}, 'manifest.schema.json')
        validate_document(values['CommandExecution'].to_dict(), 'command')

    def test_ledger_envelope_and_seal_validate(self):
        entry = {'schema_version': 1, 'run_id': 'r', 'context_sha256': DIGEST, 'sequence': 1,
                 'previous_sha256': None, 'record_type': 'component',
                 'record': Component('c', 'n').to_dict(), 'sha256': DIGEST}
        validate_document(entry, 'ledger-entry')
        validate_document({'schema_version': 1, 'run_id': 'r', 'context_sha256': DIGEST, 'entries': 0,
                           'last_sha256': None}, 'ledger-seal')
        validate_document({'schema_version': 1, 'run_id': 'r', 'status': 'partial',
                           'ended_at': STAMP, 'ledger_entries': 1,
                           'ledger_last_sha256': DIGEST}, 'result')
        entry['record'] = samples()['Evidence'].to_dict()
        with self.assertRaises(ValidationError):
            validate_document(entry, 'ledger-entry')

    def test_hashes_status_unknown_fields_and_boolean_integers_rejected(self):
        baseline = samples()['InputFile'].to_dict()
        for changes in ({'sha256': 'wrong'}, {'status': 'success'}, {'size': True},
                        {'extra': 1}, {'sha256': None}, {'size': -1}):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                validate_document(
                    {'schema_version': 1, 'run_id': 'r', 'inputs': [{**baseline, **changes}]}, 'manifest')
        with self.assertRaises(ValidationError):
            validate_model(Coverage('c', 'scope', Status.OK, counters={'attempted': -1}))

    def test_nonempty_assertion_evidence_required(self):
        with self.assertRaises(ValidationError):
            validate_model(Assertion('a', 'c', 'version', '1', ()))

    def test_locator_pointer_and_line_rules(self):
        for locator in (SourceLocator(json_pointer='not/a/pointer'),
                        SourceLocator(json_pointer='/bad~escape'), SourceLocator(line_start=0),
                        SourceLocator(line_start=5, line_end=2), SourceLocator(line_end=2)):
            with self.subTest(locator=locator), self.assertRaises(ValidationError):
                validate_model(locator)
        validate_model(SourceLocator(json_pointer='/valid~0name/~1slash', line_start=1, line_end=2))
        with self.assertRaises(ValidationError):
            validate_model(replace(samples()['Evidence'], locator=SourceLocator(line_start=5, line_end=3)))

    def test_duplicate_contexts_and_unregistered_roots_rejected(self):
        run = samples()['RunContext']
        for invalid in (replace(run, build_contexts=run.build_contexts * 2),
                        replace(run, roots=run.roots * 2), replace(run, analyzers=run.analyzers * 2),
                        replace(run, roots=()),
                        replace(run, project_root=replace(run.project_root, environment_id='other'))):
            with self.subTest(run=invalid), self.assertRaises(ValidationError):
                validate_model(invalid)

    def test_content_id_reuse_across_paths_preserves_occurrences(self):
        run = samples()['RunContext']
        first = run.inputs[0]
        second = replace(first, path=replace(first.path, raw_path='second', relative_path='second',
                                             resolved_path='/synthetic/project/second'))
        validate_model(replace(run, inputs=(first, second)))
        with self.assertRaises(ValidationError):
            validate_model(replace(run, inputs=(first, replace(second, sha256='b' * 64))))

    def test_build_paths_must_belong_to_original_build_environment(self):
        run = samples()['RunContext']
        build = run.build_contexts[0]
        foreign_build = replace(build, environment_id='historical')
        for model in (foreign_build, replace(run, build_contexts=(foreign_build,))):
            with self.subTest(model=type(model).__name__), self.assertRaises(ValidationError):
                validate_model(model)
        mapped = replace(build.build_roots[0], environment_id='historical',
                         resolution_environment_id='local-env', resolution_method='mapped-relative')
        validate_model(replace(foreign_build, build_roots=(mapped,)))

    def test_empty_ledger_seal_requires_context_binding(self):
        seal = {'schema_version': 1, 'run_id': 'r', 'entries': 0, 'last_sha256': None}
        with self.assertRaises(ValidationError):
            validate_document(seal, 'ledger-seal')
        validate_document({**seal, 'context_sha256': DIGEST}, 'ledger-seal')

    def test_unavailable_input_retains_error_without_invented_hash(self):
        invalid = InputFile('missing', samples()['PathRef'], None, None, Status.UNAVAILABLE, 'not found')
        validate_model(invalid)
        self.assertIsNone(invalid.sha256)

    def test_unknown_schema_and_network_refs_are_rejected(self):
        with self.assertRaises(ValidationError):
            validate_document({}, '../unknown')
        with self.assertRaises(ValidationError):
            _validate({}, {'$ref': 'https://external.invalid/no-network.schema.json'})

    def test_schema_version_is_pinned_and_timestamps_are_checked(self):
        for updates in ({'schema_version': 2}, {'created_at': 'yesterday'}, {'schema_version': True}):
            with self.subTest(updates=updates), self.assertRaises(ValidationError):
                validate_document({**samples()['RunContext'].to_dict(), **updates}, 'run')

    def test_schema_validation_rejects_non_json_in_open_claim_values(self):
        baseline = samples()['RunContext'].to_dict()
        baseline['build_contexts'][0]['configuration'] = {'bad': float('nan')}
        with self.assertRaises(ValidationError):
            validate_document(baseline, 'run')
        baseline['build_contexts'][0]['configuration'] = {1: 'bad-key'}
        with self.assertRaises(ValidationError):
            validate_document(baseline, 'run')


if __name__ == '__main__':
    unittest.main()
