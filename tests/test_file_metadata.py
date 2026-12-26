import unittest
from unittest.mock import patch

from threat_engine import extract_virustotal_file_metadata
from malware_tools import malwarebazaar_hash_lookup


class VirusTotalFileMetadataTests(unittest.TestCase):
    def test_extracts_names_detections_and_sandbox_family(self):
        sha256 = "a" * 64
        payload = {
            "data": {
                "id": sha256,
                "attributes": {
                    "sha256": sha256,
                    "sha1": "b" * 40,
                    "md5": "c" * 32,
                    "meaningful_name": "sample.exe",
                    "names": ["sample.exe", "invoice.scr"],
                    "size": 12345,
                    "type_description": "Win32 EXE",
                    "first_submission_date": 1700000000,
                    "last_analysis_date": 1700000100,
                    "last_analysis_stats": {"malicious": 9, "suspicious": 1, "undetected": 60},
                    "last_analysis_results": {
                        "Engine One": {"engine_name": "Engine One", "category": "malicious", "result": "Trojan.Test"},
                        "Engine Two": {"engine_name": "Engine Two", "category": "undetected", "result": None},
                    },
                    "sandbox_verdicts": {
                        "Sandbox A": {"category": "malicious", "confidence": 90, "malware_names": ["WannaCry"]}
                    },
                },
            }
        }
        metadata = extract_virustotal_file_metadata(payload, sha256)
        self.assertEqual(metadata["meaningful_name"], "sample.exe")
        self.assertEqual(metadata["names"], ["sample.exe", "invoice.scr"])
        self.assertEqual(metadata["last_analysis_stats"]["malicious"], 9)
        self.assertEqual(metadata["detections"][0]["Detection name"], "Trojan.Test")
        self.assertEqual(metadata["sandbox_families"][0]["Family"], "WannaCry")
        self.assertTrue(metadata["source_url"].endswith(sha256))


class MalwareBazaarMetadataTests(unittest.TestCase):
    @patch("malware_tools._post_malwarebazaar")
    def test_returns_filename_family_and_file_properties(self, mock_api):
        sha256 = "d" * 64
        mock_api.return_value = ({
            "query_status": "ok",
            "data": [{
                "file_name": "sample-wannacry.exe",
                "sha256_hash": sha256,
                "md5_hash": "e" * 32,
                "sha1_hash": "f" * 40,
                "signature": "WannaCry",
                "file_type": "exe",
                "file_format": "PE32",
                "file_arch": "x86",
                "file_size": 12345,
                "file_type_mime": "application/x-dosexec",
                "first_seen": "2026-09-27 09:15:53",
                "last_seen": "2026-09-28 09:15:53",
                "tags": ["ransomware", "wannacry"],
                "ssdeep": "sample-ssdeep",
            }]
        }, None)
        finding = malwarebazaar_hash_lookup(sha256)
        self.assertEqual(finding["Result"], "Match")
        self.assertEqual(finding["metadata"]["catalogue_filename"], "sample-wannacry.exe")
        self.assertEqual(finding["metadata"]["malware_family"], "WannaCry")
        self.assertEqual(finding["metadata"]["file_size"], 12345)
        self.assertEqual(finding["metadata"]["tags"], ["ransomware", "wannacry"])
        self.assertIn(sha256, finding["metadata"]["source_url"])


if __name__ == "__main__":
    unittest.main()
