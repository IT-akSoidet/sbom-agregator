import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from sbom_builder.integrity import verify_inputs
from sbom_builder.model import EnvironmentInfo, InputFile, PathRef, PathRoot, Status
from sbom_builder.runner import create_run


class InputIntegrityTests(unittest.TestCase):
    def test_changed_missing_and_original_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "source"
            project.mkdir()
            source = project / "metadata"
            source.write_bytes(b"abc")
            session = create_run(project, root / "runs", inputs=["metadata"], capture_git=False)
            self.assertTrue(verify_inputs(session.context, local_environment_id=session.context.environment.id)["ok"])
            source.write_bytes(b"abd")
            changed = verify_inputs(session.context, local_environment_id=session.context.environment.id)
            self.assertFalse(changed["ok"])
            self.assertNotEqual(changed["inputs"][0]["expected_sha256"], changed["inputs"][0]["actual_sha256"])
            source.unlink()
            self.assertFalse(verify_inputs(session.context, local_environment_id=session.context.environment.id)["ok"])
            self.assertEqual(session.context.inputs[0].sha256,
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_foreign_same_absolute_path_is_not_hashed_implicitly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            session = create_run(root, root / "runs", capture_git=False, environment=EnvironmentInfo("local"))
            foreign = PathRoot("foreign", "other-host", str(root))
            path = PathRef(str(root / "metadata"), "foreign", "other-host")
            context = replace(session.context, roots=session.context.roots + (foreign,),
                              inputs=(InputFile("historical", path, "0" * 64, 3, Status.OK),))
            with patch("sbom_builder.integrity.sha256_file", side_effect=AssertionError("must not touch host")):
                report = verify_inputs(context, local_environment_id="local")
            self.assertFalse(report["ok"])
            self.assertIsNone(report["inputs"][0]["actual_sha256"])

    def test_whole_run_from_another_environment_never_reuses_saved_mappings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            session = create_run(root, root / "runs", capture_git=False, environment=EnvironmentInfo("captured-host"))
            with patch("sbom_builder.integrity.PathResolver.resolve", side_effect=AssertionError("no lookup")), \
                    patch("sbom_builder.integrity.sha256_file", side_effect=AssertionError("no hashing")):
                with self.assertRaises(ValueError):
                    verify_inputs(session.context, local_environment_id="another-host")


if __name__ == "__main__":
    unittest.main()
