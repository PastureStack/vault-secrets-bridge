import copy,importlib.util,unittest
from pathlib import Path
s=importlib.util.spec_from_file_location('transition',Path(__file__).with_name('verify-official-runtime-packages.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Transition(unittest.TestCase):
 def setUp(self):
  self.a={'bomFormat':'CycloneDX','components':[{'name':'lib','version':'1','purl':'pkg:deb/ubuntu/lib@1?arch=amd64&distro=ubuntu-26.04'}]};self.b=copy.deepcopy(self.a);self.b['components'][0].update(version='2',purl='pkg:deb/ubuntu/lib@2?arch=amd64&distro=ubuntu-26.04')
 def test_exact_update(self):self.assertTrue(m.verify(self.a,self.b,{'lib':'2'})['accepted'])
 def test_unchanged(self):self.assertEqual(m.verify(self.a,self.a,{})['officialPackageChanges'],[])
 def test_unrelated_or_wrong_version(self):
  for versions in ({},{'lib':'3'}):
   with self.assertRaises(ValueError):m.verify(self.a,self.b,versions)
 def test_extra_removed_or_empty(self):
  for components in ([],self.b['components']+[{'name':'other','version':'1','purl':'pkg:deb/ubuntu/other@1'}]):
   with self.assertRaises(ValueError):m.verify(self.a,{'bomFormat':'CycloneDX','components':components},{'lib':'2'})
 def test_wrong_purl(self):
  self.b['components'][0]['purl']='pkg:deb/ubuntu/lib@2?arch=arm64&distro=ubuntu-26.04'
  with self.assertRaises(ValueError):m.verify(self.a,self.b,{'lib':'2'})
if __name__=='__main__':unittest.main()
