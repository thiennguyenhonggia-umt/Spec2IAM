import unittest
from verifier.z3_prover import verify_policy_safety

class TestZ3(unittest.TestCase):
    def test_esc(self):
        self.assertFalse(verify_policy_safety({'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['iam:PassRole'],'Resource':'*'}]})['verified'])
    def test_s3_http(self):
        self.assertFalse(verify_policy_safety({'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['s3:GetObject'],'Resource':'arn:aws:s3:::b/*'}]})['verified'])
    def test_safe(self):
        self.assertTrue(verify_policy_safety({'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':['s3:GetObject'],'Resource':'arn:aws:s3:::b/*','Condition':{'Bool':{'aws:SecureTransport':'true'}}}]})['verified'])

if __name__ == '__main__':
    unittest.main()
