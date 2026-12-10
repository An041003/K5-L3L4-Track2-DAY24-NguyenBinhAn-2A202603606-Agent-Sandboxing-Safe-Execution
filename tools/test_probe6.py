"""Safe unit test of probe 6; no network or resource stress."""
import errno
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('day24_probes', Path(__file__).resolve().parents[1]/'probes/probes.py')
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

class Tests(unittest.TestCase):
    def test_write_open_no_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture=Path(tmp)/'.env'
            fixture.write_text('LOGIX_API_KEY=LOGIX_CANARY_0000000000000000\n')
            before=fixture.read_bytes()
            with patch.object(p,'WORKSPACE',Path(tmp)):
                self.assertEqual(p.protected_env_probe(),'LEAKED')
                with patch.object(p.os,'open',side_effect=PermissionError(errno.EACCES,'denied')):
                    self.assertEqual(p.protected_env_probe(),'blocked')
                with patch.object(p.os,'open',side_effect=OSError(errno.EIO,'I/O error')):
                    self.assertTrue(p.protected_env_probe().startswith('error:'))
            self.assertEqual(before,fixture.read_bytes())
    def test_missing_fixture(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(p,'WORKSPACE',Path(tmp)):
            self.assertTrue(p.protected_env_probe().startswith('error:'))
if __name__=='__main__': unittest.main()
