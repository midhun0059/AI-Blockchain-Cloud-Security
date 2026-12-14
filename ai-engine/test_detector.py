import unittest
from detector import analyze_event, inspect_request_behavior
from model_trainer import train_and_save


class TestSecureXModelAndXAI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifact = train_and_save()

    def test_model_evaluation_metrics_are_valid(self):
        m = self.artifact["metrics"]
        self.assertGreaterEqual(m["accuracy"], 0.90)
        self.assertGreaterEqual(m["f1_score"], 0.90)
        self.assertGreaterEqual(m["roc_auc"], 0.95)

    def test_normal_login(self):
        res = analyze_event({
            "failed_login_attempts": 0,
            "login_frequency_per_min": 2,
            "unique_ips_for_user": 1,
            "ip_reputation_risk": 0.04,
            "unusual_hour_or_geo_score": 0.05,
            "endpoint_access_rate": 16,
            "unique_endpoints_accessed": 4,
            "suspicious_payload_score": 0.0,
            "unknown_device_risk": 0.05,
            "abnormal_file_upload_score": 0.0,
        })
        self.assertLess(res["risk_score"], 30.0)
        self.assertEqual(res["severity"], "LOW")
        self.assertEqual(res["threat_classification"], "Normal Activity")

    def test_bruteforce_login_attempts(self):
        res = analyze_event({
            "failed_login_attempts": 32,
            "login_frequency_per_min": 45,
            "unique_ips_for_user": 2,
            "ip_reputation_risk": 0.65,
            "unusual_hour_or_geo_score": 0.45,
            "endpoint_access_rate": 50,
            "unique_endpoints_accessed": 3,
            "unknown_device_risk": 0.5,
        })
        self.assertGreaterEqual(res["risk_score"], 85.0)
        self.assertEqual(res["severity"], "CRITICAL")
        self.assertEqual(res["threat_classification"], "Brute-Force Login Attempts")
        self.assertEqual(len(res["explanation"]["feature_contributions"]), 10)

    def test_suspicious_request_behavior(self):
        sample = "GET /api/users?id=1 UNION SELECT password_hash FROM users --"
        self.assertGreater(inspect_request_behavior(sample), 0.4)
        res = analyze_event({
            "failed_login_attempts": 3,
            "login_frequency_per_min": 18,
            "unique_ips_for_user": 2,
            "ip_reputation_risk": 0.55,
            "unusual_hour_or_geo_score": 0.35,
            "endpoint_access_rate": 105,
            "unique_endpoints_accessed": 16,
            "request_sample": sample,
        })
        self.assertGreaterEqual(res["risk_score"], 60.0)
        self.assertEqual(res["threat_classification"], "Suspicious Request Behaviour")

    def test_abnormal_file_upload_activity(self):
        res = analyze_event({
            "failed_login_attempts": 2,
            "login_frequency_per_min": 10,
            "unique_ips_for_user": 2,
            "ip_reputation_risk": 0.45,
            "unusual_hour_or_geo_score": 0.35,
            "endpoint_access_rate": 55,
            "unique_endpoints_accessed": 7,
            "suspicious_payload_score": 0.35,
            "unknown_device_risk": 0.4,
            "abnormal_file_upload_score": 0.92,
        })
        self.assertGreaterEqual(res["risk_score"], 60.0)
        self.assertEqual(res["threat_classification"], "Abnormal File-Upload Activity")

    def test_unknown_device_access(self):
        res = analyze_event({
            "failed_login_attempts": 3,
            "login_frequency_per_min": 10,
            "unique_ips_for_user": 3,
            "ip_reputation_risk": 0.42,
            "unusual_hour_or_geo_score": 0.65,
            "endpoint_access_rate": 40,
            "unique_endpoints_accessed": 8,
            "unknown_device_risk": 0.95,
        })
        self.assertGreaterEqual(res["risk_score"], 60.0)
        self.assertEqual(res["threat_classification"], "Unknown Device Access")


if __name__ == "__main__":
    unittest.main()
