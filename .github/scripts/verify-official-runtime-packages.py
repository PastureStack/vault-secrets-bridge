"""Only declared official package revisions may change after backport qualification."""
import json,sys
from pathlib import Path
def verify(before,after,versions):
 def packages(bom):
  if bom.get('bomFormat')!='CycloneDX':raise ValueError('CycloneDX required')
  values={}
  for p in bom.get('components',[]):
   if not p.get('purl','').startswith('pkg:deb/ubuntu/'):continue
   if p['name'] in values:raise ValueError('Duplicate package')
   values[p['name']]=(p['version'],p['purl'])
  if not values:raise ValueError('Ubuntu inventory missing')
  return values
 a,b=packages(before),packages(after)
 if a.keys()!=b.keys():raise ValueError('Installed package set changed')
 changed=[]
 for name,old in a.items():
  if old==b[name]:continue
  if name not in versions or b[name][0]!=versions[name]:raise ValueError('Undeclared official package change: '+name)
  prefix=old[1].split('@')[0]+'@';suffix='?'+old[1].split('?',1)[1]
  if b[name][1]!=prefix+versions[name]+suffix:raise ValueError('Official package PURL mismatch')
  changed.append(name)
 return {'accepted':True,'officialPackageChanges':sorted(changed),'installedPackageSetPreserved':True}
if __name__=='__main__':
 before,after,lock=map(Path,sys.argv[1:]);versions=dict(line.split('=',1) for line in lock.read_text().splitlines() if line and not line.startswith('#'))
 print(json.dumps(verify(json.loads(before.read_bytes()),json.loads(after.read_bytes()),versions)))
