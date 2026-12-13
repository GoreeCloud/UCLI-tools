"""PoolEngine: bounded block dependency graph and nominal capacity model."""
import hmac
import json
import os
from pathlib import Path
import sys

from . import storage_inventory as inv
from . import storage_drift as drift
from . import storage_plan as model

FLAGS = dict(schema_version=1, kind='storage-pool-topology', advisory_only=True,
             execution_authorized=False, atomic_snapshot=False,
             physical_independence_verified=False, disk_write_supported=False)
TYPES = ('direct','virtual','md','device-mapper','partition')
LEVELS = ('linear','raid0','raid1','raid4','raid5','raid6','raid10','unknown')
MAX_EDGES = 1024


def _graph(record, pin):
    drift._sha(pin)
    model.fields(record,' '.join(FLAGS)+' inventory nodes pool_sha256')
    for key,value in FLAGS.items():
        model.require(type(record[key]) is type(value) and record[key]==value,
                      'unsupported pool topology envelope')
    rows=drift.validate(record['inventory'])
    nodes=record['nodes']
    model.require(type(nodes) is list and len(nodes)==len(rows),'invalid pool node count')
    by_name={}
    edges=0
    for node in nodes:
        model.fields(node,'kernel_name layer slaves holders md_level md_degraded md_raid_disks')
        name=drift._name(node['kernel_name'])
        model.require(name in rows and name not in by_name,'unknown or duplicate pool node')
        layer=node['layer']
        model.require(type(layer) is str and layer in TYPES
                      and (layer=='partition')==(rows[name]['kind']=='partition'),
                      'inconsistent pool layer')
        for kind in ('slaves','holders'):
            links=node[kind]
            model.require(type(links) is list and len(links)<=len(rows),'invalid dependency list')
            for link in links:
                model.require(drift._name(link) in rows and link!=name,'unresolved or self dependency')
            model.require(links==sorted(set(links)),'noncanonical dependency list')
            edges+=len(links)
        if layer=='md':
            model.require(type(node['md_level']) is str and node['md_level'] in LEVELS,
                          'invalid MD level')
            degraded, disks=node['md_degraded'],node['md_raid_disks']
            if degraded is not None:
                drift._uint(degraded,inv.MAX_DEVICES)
            if disks is not None:
                drift._uint(disks,inv.MAX_DEVICES)
            model.require(degraded is None or disks is None or degraded<=disks,
                          'inconsistent MD degradation')
        else:
            model.require(all(node[k] is None for k in ('md_level','md_degraded','md_raid_disks')),
                          'MD data on non-MD node')
        if layer in ('direct','partition'):
            model.require(not node['slaves'],'unexpected dependencies on direct node')
        by_name[name]=node
    model.require(list(by_name)==sorted(rows) and edges<=2*MAX_EDGES,
                  'noncanonical or oversized dependency graph')
    parents={}
    consumers={name:set(node['holders']) for name,node in by_name.items()}
    for name,node in by_name.items():
        for slave in node['slaves']:
            model.require(name in by_name[slave]['holders'],'nonreciprocal dependency')
        for holder in node['holders']:
            model.require(name in by_name[holder]['slaves'],'nonreciprocal dependency')
        deps=set(node['slaves'])
        if node['layer']=='partition':
            parent=rows[name]['parent']
            deps.add(parent)
            consumers[parent].add(name)
        parents[name]=deps
    # Iterative closure: bounded graph, no recursion and no path enumeration.
    roots={}
    pending=set(rows)
    while pending:
        ready=[name for name in sorted(pending) if parents[name]<=roots.keys()]
        model.require(bool(ready),'cyclic block dependency graph')
        for name in ready:
            roots[name]=set().union(*(roots[x] for x in parents[name])) if parents[name] else {name}
            pending.remove(name)
    drift._sha(record['pool_sha256'])
    payload={k:v for k,v in record.items() if k!='pool_sha256'}
    model.require(hmac.compare_digest(model.digest(payload),record['pool_sha256'])
                  and hmac.compare_digest(record['pool_sha256'],pin),
                  'retained pool digest mismatch')
    return rows,by_name,roots,consumers


def _links(path,kind,root,names,*,optional=False):
    result=[]
    try:
        entries=os.scandir(path/kind)
    except FileNotFoundError:
        if not optional:
            raise
        return []
    with entries:
        for entry in entries:
            model.require(len(result)<inv.MAX_DEVICES and entry.name in names,
                          'unresolved or oversized block dependency')
            model.require(Path(entry.path).resolve(strict=True)==(root/entry.name).resolve(strict=True),
                          'dependency link mapping changed')
            result.append(entry.name)
    return sorted(result)


def _snapshot(root,devices):
    rows=inv._collect(root,devices)
    names={r['kernel_name'] for r in rows}
    nodes=[]
    for row in rows:
        name=row['kernel_name']
        path=(root/name).resolve(strict=True)
        model.require(path.is_relative_to(devices) and path.name==name,
                      'unresolved dependency path')
        holders=_links(path,'holders',root,names)
        # Linux partition kobjects expose holders but no slaves directory.
        # A partition's parent is represented separately by the graph.
        slaves=_links(path,'slaves',root,names,optional=row['kind']=='partition')
        level=degraded=disks=None
        if row['kind']=='partition':
            layer='partition'
        elif (path/'md').is_dir():
            layer='md'
            try:
                level=inv._text(path/'md'/'level').strip()
                if level not in LEVELS:
                    level='unknown'
            except FileNotFoundError:
                level='unknown'
            for key in ('degraded','raid_disks'):
                try:
                    value=inv._number(path/'md'/key,inv.MAX_DEVICES)
                except FileNotFoundError:
                    value=None
                if key=='degraded':
                    degraded=value
                else:
                    disks=value
        elif (path/'dm').is_dir():
            layer='device-mapper'
        else:
            layer='virtual' if path.is_relative_to(devices/'virtual') else 'direct'
        nodes.append(dict(kernel_name=name,layer=layer,slaves=slaves,holders=holders,
                          md_level=level,md_degraded=degraded,md_raid_disks=disks))
    inventory=dict(drift.FLAGS,topology_sha256=model.digest(rows),devices=rows)
    payload=dict(FLAGS,inventory=inventory,nodes=nodes)
    result=dict(payload,pool_sha256=model.digest(payload))
    _graph(result,result['pool_sha256'])
    # A live record must fit the existing bounded reader even when emitted
    # with the CLI's indented JSON formatting and a final newline.
    model.require(len(json.dumps(result,ensure_ascii=True,indent=2,allow_nan=False).encode('ascii'))+1
                  <=model.LIMIT,'pool record exceeds bounded JSON size')
    return result


def topology():
    model.require(sys.platform.startswith('linux'),'pool topology requires Linux')
    try:
        first=_snapshot(Path('/sys/class/block'),Path('/sys/devices'))
        second=_snapshot(Path('/sys/class/block'),Path('/sys/devices'))
    except (OSError,UnicodeError,RecursionError):
        raise ValueError('pool topology unavailable or changed') from None
    model.require(first==second,'pool topology changed between observations')
    return first


def assess(record,request,pin):
    rows,nodes,roots,consumers=_graph(record,pin)
    model.fields(request,'schema_version layout members reserve_bytes required_bytes')
    model.require(type(request['schema_version']) is int and request['schema_version']==1,
                  'unsupported pool request schema')
    layout=request['layout']
    minimum={'linear':1,'raid0':2,'raid1':2,'raid5':3,'raid6':4}
    model.require(type(layout) is str and layout in minimum,'unsupported pool layout')
    members=request['members']
    model.require(type(members) is list and minimum[layout]<=len(members)<=32,
                  'unsupported pool member count')
    reserve=model.uint(request['reserve_bytes'])
    required=model.uint(request['required_bytes'],1)
    selected=set()
    seen_roots=set()
    sizes=[]
    blockers=set()
    for value in members:
        name=drift._name(value)
        model.require(name in rows and name not in selected,'unknown or duplicate pool member')
        selected.add(name)
        row,node=rows[name],nodes[name]
        if node['layer'] not in ('direct','partition') or any(nodes[x]['layer']!='direct' for x in roots[name]):
            blockers.add('stacked-or-virtual-member')
        if seen_roots & roots[name]:
            blockers.add('shared-observed-backing-root')
        seen_roots.update(roots[name])
        if consumers[name] or (row['kind']=='partition' and nodes[row['parent']]['holders']):
            # A holder of the entire parent can access this partition's
            # backing extent even when the partition has no direct holder.
            blockers.add('existing-block-consumer')
        if row['read_only'] or any(rows[x]['read_only'] for x in roots[name]):
            blockers.add('read-only-member')
        if not row['size_bytes']:
            blockers.add('zero-capacity-member')
        sizes.append(row['size_bytes'])
    n=len(sizes)
    # Idealized equal-member RAID model before metadata, alignment, filesystem
    # and allocation overhead; unequal members are explicitly unqualified.
    nominal=sum(sizes) if layout=='linear' else min(sizes)*{
        'raid0':n,'raid1':1,'raid5':n-1,'raid6':n-2}[layout]
    model.require(nominal<=model.MAX,'nominal capacity exceeds bound')
    available=max(0,nominal-reserve)
    if required>available:
        blockers.add('nominal-capacity-shortfall')
    if layout!='linear' and len(set(sizes))!=1:
        blockers.add('unequal-member-size-unqualified')
    if len({rows[name]['logical_sector_bytes'] for name in selected})!=1:
        blockers.add('mixed-sector-size-unqualified')
    tolerance={'linear':0,'raid0':0,'raid1':n-1,'raid5':1,'raid6':2}[layout]
    return model.envelope('storage-pool-assessment',ok=not blockers,
                          layout=layout,member_count=n,observed_root_count=len(seen_roots),
                          nominal_capacity_model_bytes=nominal,
                          nominal_after_reserve_bytes=available,required_bytes=required,
                          ideal_member_loss_tolerance=tolerance,
                          observed_blockers=sorted(blockers),pool_sha256=pin,
                          record_origin_verified=False,physical_independence_verified=False,
                          member_availability_verified=False,usable_capacity_verified=False,
                          filesystem_verified=False,array_health_verified=False,
                          disk_write_supported=False)


def assess_files(topology_path,request_path,expected_sha256):
    drift._sha(expected_sha256)
    record=model.read_record(topology_path)
    _graph(record,expected_sha256)
    return assess(record,model.read_record(request_path),expected_sha256)
