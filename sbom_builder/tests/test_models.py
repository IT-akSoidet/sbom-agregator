"""Serialization/immutability tests use synthetic metadata, not project trees."""
import dataclasses
import json
import unittest

from sbom_builder.model import (
    ALL_MODELS, MODEL_TYPES, AnalyzerInfo, Artifact, Assertion, AssertionStatus,
    BuildContext, CommandExecution, Component, Coverage, Diagnostic, EnvironmentInfo,
    Evidence, InputFile, PathRef, PathRoot, Relationship, RunContext, SourceLocator,
    SourceState, Status, SymlinkStep, ToolInfo,
)
from sbom_builder.validation import validate_model

DIGEST = 'a' * 64
STAMP = '2026-12-13T10:00:00Z'


def samples():
    root = PathRoot('project', 'local-env', '/synthetic/project')
    path = PathRef('input.json', root.id, root.environment_id, 'input.json',
                   '/synthetic/project/input.json', (), 'local-env', 'relative', True)
    locator = SourceLocator('/components/0/version', 2, 4, None, 17)
    env = EnvironmentInfo('local-env', 'synthetic-os', 'synthetic-arch')
    tool = ToolInfo('synthetic-compiler', 'compiler-release')
    analyzer = AnalyzerInfo('parser', 'generic-parser', '1', Status.OK)
    source = SourceState('a' * 40, False, '', DIGEST, Status.OK)
    input_file = InputFile('sha256:' + DIGEST, path, DIGEST, 10, Status.OK)
    build = BuildContext('config-one', 'one', env.id, 'user-declared', tool,
                         ToolInfo('synthetic-linker', '1'), 'synthetic-arch',
                         {'defines': ['A', 'B'], 'nested': {'debug': False}}, (path,), ())
    run = RunContext('run-1', STAMP, path, env, (root,), source, (build,), (input_file,), (analyzer,))
    return {
        'PathRoot': root, 'SymlinkStep': SymlinkStep('link', 'destination'), 'PathRef': path,
        'SourceLocator': locator, 'EnvironmentInfo': env, 'ToolInfo': tool,
        'AnalyzerInfo': analyzer, 'SourceState': source, 'InputFile': input_file,
        'BuildContext': build, 'RunContext': run, 'Component': Component('c-1', 'same-name'),
        'Artifact': Artifact('f-1', path, 'unknown', DIGEST, None, build.id),
        'Evidence': Evidence('e-1', 'metadata', 'fixture', input_file.id, path, DIGEST,
                             locator, build.id, AssertionStatus.OBSERVED),
        'Assertion': Assertion('a-1', 'c-1', 'version', {'kind': 'upstream-release', 'text': '1'},
                               ('e-1',), build.id, AssertionStatus.DECLARED),
        'Relationship': Relationship('r-1', 'c-1', 'f-1', 'represented-by', ('e-1',)),
        'Diagnostic': Diagnostic('d-1', 'missing-data', 'No version asserted',
                                 details={'sources': ['a', 'b']}),
        'Coverage': Coverage('cv-1', 'inputs', Status.PARTIAL, counters={'attempted': 3, 'read': 1}),
        'CommandExecution': CommandExecution('cmd-1', ('tool', '--version'), path, env.id,
                                             STAMP, STAMP, 0.0, Status.SKIPPED),
    }


class ModelTests(unittest.TestCase):
    def test_roundtrip_every_model(self):
        values = samples()
        self.assertEqual(set(values), set(ALL_MODELS))
        for name, value in values.items():
            with self.subTest(model=name):
                decoded = type(value).from_dict(json.loads(json.dumps(value.to_dict())))
                self.assertEqual(value, decoded)
                self.assertIsInstance(decoded, type(value))
                validate_model(decoded)

    def test_nested_models_and_enums_are_reconstructed(self):
        run = RunContext.from_dict(samples()['RunContext'].to_dict())
        self.assertIsInstance(run.inputs[0].path, PathRef)
        self.assertIsInstance(run.analyzers[0].status, Status)
        self.assertIsInstance(run.build_contexts[0].compiler, ToolInfo)
        self.assertIsInstance(run.roots[0], PathRoot)

    def test_frozen_dataclass_and_nested_json(self):
        source = {'nested': {'items': ['one']}}
        assertion = Assertion('a', 'c', 'claim', source, ('e',))
        source['nested']['items'].append('two')
        self.assertEqual(assertion.value['nested']['items'], ('one',))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            assertion.id = 'changed'
        with self.assertRaises(TypeError):
            assertion.value['nested']['items'] = ('replacement',)
        with self.assertRaises(AttributeError):
            assertion.value['nested']['items'].append('changed')

    def test_to_dict_is_detached(self):
        build = samples()['BuildContext']
        data = build.to_dict()
        data['configuration']['defines'].append('MUTATION')
        self.assertEqual(build.configuration['defines'], ('A', 'B'))

    def test_names_are_not_identity(self):
        a, b = Component('a', 'same'), Component('b', 'same')
        self.assertNotEqual(a.id, b.id)
        self.assertNotEqual(a, b)

    def test_conflicting_versions_can_coexist_without_replacement(self):
        one = Assertion('a1', 'c', 'version', {'kind': 'upstream-release', 'text': '1'},
                        ('e1',), status=AssertionStatus.CONFLICTING)
        two = Assertion('a2', 'c', 'version', {'kind': 'upstream-release', 'text': '2'},
                        ('e2',), status=AssertionStatus.CONFLICTING)
        for assertion in (one, two):
            validate_model(assertion)
        self.assertEqual(one.subject_id, two.subject_id)
        self.assertNotEqual(one.value, two.value)
        self.assertEqual((one.value['text'], two.value['text']), ('1', '2'))

    def test_from_dict_rejects_unknown_missing_and_bad_types(self):
        for value in ({'id': 'c', 'name': 'n', 'unexpected': 1}, {'id': 'c'},
                      {'id': 42, 'name': 'n'}, {1: 'bad'}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Component.from_dict(value)
        with self.assertRaises(ValueError):
            SourceLocator(line_start=True)
        with self.assertRaises(ValueError):
            CommandExecution('a', ('a',), samples()['PathRef'], 'e', STAMP, STAMP,
                             float('nan'), Status.FAILED)

    def test_non_json_values_and_nonfinite_numbers_rejected(self):
        for bad in ({1: 'invalid-key'}, {'bad': float('nan')}, {'bad': float('inf')}, {'bad': object()}):
            with self.subTest(value=str(bad)), self.assertRaises(ValueError):
                Assertion('a', 'c', 'value', bad, ('e',))

    def test_defaults_are_independent_immutable_objects(self):
        first = BuildContext('a', 'a', 'env')
        second = BuildContext('b', 'b', 'env')
        self.assertEqual(dict(first.configuration), {})
        self.assertIsNot(first.configuration, second.configuration)
        self.assertEqual(tuple(MODEL_TYPES), ('component', 'artifact', 'evidence', 'assertion',
                                             'relationship', 'diagnostic', 'coverage', 'command'))


if __name__ == '__main__':
    unittest.main()
