import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
from ucli import storage_inventory as s


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux sysfs-shaped fixture')
class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = pathlib.Path(self.temp.name)
        self.root, self.devices = root/'class'/'block', root/'devices'
        self.root.mkdir(parents=True)
        self.disk = self.devices/'virtual'/'block'/'fixture'
        self.disk.mkdir(parents=True)
        self.part = self.disk/'fixture1'
        self.part.mkdir()
        (self.disk/'queue').mkdir()
        self.write(self.disk, {'dev':'8:0','size':'65536','ro':'0','queue/logical_block_size':'4096'})
        self.write(self.part, {'dev':'8:1','size':'8192','ro':'0','partition':'1','start':'2048'})
        (self.root/'fixture').symlink_to(self.disk, target_is_directory=True)
        (self.root/'fixture1').symlink_to(self.part, target_is_directory=True)

    def write(self, path, values):
        for key, value in values.items():
            (path/key).write_text(value+'\n', encoding='ascii')

    def observe(self):
        return s._observe(self.root, self.devices)

    def test_geometry_512_units_on_4k_disk(self):
        result = self.observe()
        disk, part = result['devices']
        self.assertEqual(disk['size_bytes'], 65536*512)
        self.assertEqual(part['start_bytes'], 2048*512)
        self.assertEqual(part['end_bytes_exclusive'], (2048+8192)*512)
        self.assertEqual(part['logical_sector_bytes'], 4096)
        self.assertFalse(result['stable_identity_verified'])
        self.assertFalse(result['usable_geometry_verified'])
        self.assertFalse(result['disk_write_supported'])
        self.assertEqual(result['topology_sha256'], self.observe()['topology_sha256'])

    def test_invalid_extent(self):
        self.write(self.part, {'start':'65536'})
        with self.assertRaises(ValueError):
            self.observe()

    def test_misaligned_extent(self):
        self.write(self.part, {'start':'2049'})
        with self.assertRaises(ValueError):
            self.observe()

    def test_duplicate_device_number(self):
        self.write(self.part, {'dev':'8:0'})
        with self.assertRaises(ValueError):
            self.observe()

    def test_bad_numeric_attribute(self):
        for value in ['-1', 'abc', '9'*65]:
            self.write(self.part, {'size':value})
            with self.assertRaises(ValueError):
                self.observe()

    def test_missing_parent(self):
        (self.root/'fixture').unlink()
        with self.assertRaises(ValueError):
            self.observe()

    def test_scope_escape(self):
        outside = pathlib.Path(self.temp.name)/'outside'
        outside.mkdir()
        (self.root/'outside').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.observe()

    def test_device_bound(self):
        with patch.object(s,'MAX_DEVICES',1), self.assertRaises(ValueError):
            self.observe()

    def test_change_between_samples(self):
        with patch.object(s, '_collect', side_effect=[[{'a':1}], [{'a':2}]]):
            with self.assertRaisesRegex(ValueError,'changed'):
                self.observe()


class UnsupportedTests(unittest.TestCase):
    def test_platform_denial(self):
        with patch.object(s.sys, 'platform', 'darwin'), patch.object(s, '_observe') as observe:
            with self.assertRaisesRegex(ValueError,'requires Linux'):
                s.inventory()
            observe.assert_not_called()
