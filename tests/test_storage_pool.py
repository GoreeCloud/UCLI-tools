"""PoolEngine dependency graph and nominal capacity regression coverage."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_pool as p
from ucli import storage_drift as d
from ucli import storage_plan as m
from ucli.cli import main

M=1024*1024


def whole(name,minor,size=64*M,ro=False):
    return dict(kernel_name=name,major=8,minor=minor,size_bytes=size,
                read_only=ro,kind='whole-block-device',logical_sector_bytes=512)


def part(name,parent,minor,index,start,size):
    return dict(whole(name,minor,size),kind='partition',parent=parent,
                partition_number=index,start_bytes=start,end_bytes_exclusive=start+size)


def node(name,layer='direct',slaves=(),holders=(),**kw):
    r=dict(kernel_name=name,layer=layer,slaves=sorted(slaves),holders=sorted(holders),
           md_level=None,md_degraded=None,md_raid_disks=None)
    r.update(kw)
    return r


def record(rows,nodes):
    rows=sorted(rows,key=lambda x:x['kernel_name'])
    nodes=sorted(nodes,key=lambda x:x['kernel_name'])
    inv=dict(d.FLAGS,devices=rows,topology_sha256=m.digest(rows))
    payload=dict(p.FLAGS,inventory=inv,nodes=nodes)
    return dict(payload,pool_sha256=m.digest(payload))


def request(layout,members,reserve=0,required=1):
    return dict(schema_version=1,layout=layout,members=members,
                reserve_bytes=reserve,required_bytes=required)


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.rows=[whole('disk'+str(i),i) for i in range(4)]
        self.nodes=[node(x['kernel_name']) for x in self.rows]
        self.names=[x['kernel_name'] for x in self.rows]

    def assess(self,q,rows=None,nodes=None):
        r=record(self.rows if rows is None else rows,self.nodes if nodes is None else nodes)
        return p.assess(r,q,r['pool_sha256'])

    def test_capacity_profiles_and_reserve(self):
        for layout,count,capacity,tolerance in [('linear',4,256,0),('raid0',4,256,0),
                                               ('raid1',4,64,3),('raid5',4,192,1),
                                               ('raid6',4,128,2)]:
            with self.subTest(layout=layout):
                r=self.assess(request(layout,self.names[:count],M))
                self.assertTrue(r['ok'])
                self.assertEqual(r['nominal_capacity_model_bytes'],capacity*M)
                self.assertEqual(r['nominal_after_reserve_bytes'],(capacity-1)*M)
                self.assertEqual(r['ideal_member_loss_tolerance'],tolerance)
                for k in ('execution_authorized','physical_independence_verified',
                          'member_availability_verified','usable_capacity_verified',
                          'filesystem_verified','array_health_verified','disk_write_supported'):
                    self.assertFalse(r[k])

    def test_shortfall_and_reserve(self):
        r=self.assess(request('raid1',self.names,64*M,1))
        self.assertFalse(r['ok'])
        self.assertIn('nominal-capacity-shortfall',r['observed_blockers'])

    def test_same_parent_partitions(self):
        rows=self.rows+[part('p1','disk0',10,1,0,16*M),part('p2','disk0',11,2,16*M,16*M)]
        nodes=self.nodes+[node('p1','partition'),node('p2','partition')]
        r=self.assess(request('raid1',['p1','p2']),rows,nodes)
        self.assertIn('shared-observed-backing-root',r['observed_blockers'])
        self.assertFalse(r['ok'])
        self.assertEqual(r['observed_root_count'],1)
        r=self.assess(request('linear',['disk0']),rows,nodes)
        self.assertIn('existing-block-consumer',r['observed_blockers'])

    def test_stacked_and_existing_consumer(self):
        rows=self.rows+[whole('md0',10)]
        nodes=[node('disk0',holders=['md0']),node('disk1',holders=['md0']),
               *self.nodes[2:],node('md0','md',['disk0','disk1'],
                                    md_level='raid1',md_degraded=1,md_raid_disks=2)]
        r=self.assess(request('linear',['md0']),rows,nodes)
        self.assertIn('stacked-or-virtual-member',r['observed_blockers'])
        self.assertEqual(r['observed_root_count'],2)
        self.assertIn('existing-block-consumer',
                      self.assess(request('linear',['disk0']),rows,nodes)['observed_blockers'])

    def test_partition_of_consumed_parent_refused(self):
        rows=self.rows+[part('p1','disk0',10,1,0,16*M),whole('md0',11)]
        nodes=[node('disk0',holders=['md0']),*self.nodes[1:],node('p1','partition'),
               node('md0','md',['disk0'],md_level='raid1',md_degraded=1,md_raid_disks=2)]
        result=self.assess(request('linear',['p1']),rows,nodes)
        self.assertFalse(result['ok'])
        self.assertIn('existing-block-consumer',result['observed_blockers'])

    def test_virtual_root_and_readonly(self):
        rows=[dict(self.rows[0],read_only=True),*self.rows[1:]]
        nodes=[node('disk0','virtual'),*self.nodes[1:]]
        r=self.assess(request('linear',['disk0']),rows,nodes)
        self.assertEqual(r['observed_blockers'],['read-only-member','stacked-or-virtual-member'])

    def test_unequal_and_mixed_sectors(self):
        rows=[dict(self.rows[0],size_bytes=32*M,logical_sector_bytes=4096),*self.rows[1:]]
        r=self.assess(request('raid1',['disk0','disk1']),rows)
        self.assertIn('unequal-member-size-unqualified',r['observed_blockers'])
        self.assertIn('mixed-sector-size-unqualified',r['observed_blockers'])
        self.assertFalse(r['ok'])

    def test_request_refusals(self):
        for q in (request('raid10',self.names),request('raid6',self.names[:3]),
                  request('raid1',['disk0','disk0']),request('linear',['missing']),
                  request('linear',[],0,1),request('linear',['disk0'],True,1),
                  dict(request('linear',['disk0']),schema_version=True)):
            with self.subTest(q=q),self.assertRaises(ValueError):
                self.assess(q)

    def test_invalid_graphs(self):
        for nodes in ([node('disk0',holders=['disk1']),*self.nodes[1:]],
                      [node('disk0','virtual',slaves=['disk1'],holders=['disk1']),
                       node('disk1','virtual',slaves=['disk0'],holders=['disk0']),*self.nodes[2:]],
                      [node('disk0',holders=['missing']),*self.nodes[1:]],
                      [node('disk0',holders=['disk0']),*self.nodes[1:]],
                      [node('disk0',md_level='raid1'),*self.nodes[1:]],
                      [node('disk0','md',md_level='raid1',md_degraded=3,md_raid_disks=2),*self.nodes[1:]]):
            with self.subTest(nodes=nodes),self.assertRaises(ValueError):
                self.assess(request('linear',['disk0']),nodes=nodes)

    def test_pin_and_tampering(self):
        r=record(self.rows,self.nodes)
        with self.assertRaisesRegex(ValueError,'retained pool'):
            p.assess(r,request('linear',['disk0']),'a'*64)
        r['nodes'][0]['layer']='virtual'
        with self.assertRaisesRegex(ValueError,'retained pool'):
            p.assess(r,request('linear',['disk0']),r['pool_sha256'])

    def test_pin_before_io_and_request(self):
        with patch.object(p.model,'read_record') as read,self.assertRaises(ValueError):
            p.assess_files('unused','unused','bad')
        read.assert_not_called()
        with patch.object(p.model,'read_record',return_value=record(self.rows,self.nodes)) as read:
            with self.assertRaises(ValueError):
                p.assess_files('graph','unused','a'*64)
            self.assertEqual(read.call_count,1)

    def test_no_apply(self):
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            main(['storage','pool-topology','--apply'])


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux sysfs-shaped fixture')
class LiveTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'class'
        self.devices=Path(tmp.name)/'devices'
        self.root.mkdir();self.devices.mkdir()
        self.disk=self.add('disk0',self.devices/'pci'/'disk0',0)
        self.partition=self.add('p1',self.disk/'p1',1,partition=True)
        self.md=self.add('md0',self.devices/'virtual'/'md0',2)
        (self.md/'md').mkdir()
        for k,v in [('level','raid1'),('degraded','1'),('raid_disks','2')]:
            (self.md/'md'/k).write_text(v+'\n')
        (self.partition/'holders'/'md0').symlink_to(self.md)
        (self.md/'slaves'/'p1').symlink_to(self.partition)

    def add(self,name,path,minor,partition=False):
        path.mkdir(parents=True)
        (path/'holders').mkdir()
        if not partition:
            (path/'slaves').mkdir();(path/'queue').mkdir()
            (path/'queue'/'logical_block_size').write_text('512\n')
        else:
            (path/'partition').write_text('1\n');(path/'start').write_text('2048\n')
        for k,v in [('dev','8:'+str(minor)),('size','16384' if partition else '131072'),('ro','0')]:
            (path/k).write_text(v+'\n')
        (self.root/name).symlink_to(path,target_is_directory=True)
        return path

    def test_missing_partition_slaves_and_md_evidence(self):
        r=p._snapshot(self.root,self.devices)
        _,nodes,roots,_=p._graph(r,r['pool_sha256'])
        self.assertEqual(nodes['p1']['slaves'],[])
        self.assertEqual(nodes['md0']['md_degraded'],1)
        self.assertEqual(roots['md0'],{'disk0'})

    def test_live_record_must_fit_bounded_reader(self):
        with patch.object(p.model,'LIMIT',100),self.assertRaisesRegex(ValueError,'bounded JSON'):
            p._snapshot(self.root,self.devices)

    def test_missing_whole_slaves_refused(self):
        (self.disk/'slaves').rmdir()
        with self.assertRaises(FileNotFoundError):
            p._snapshot(self.root,self.devices)

    def test_wrong_link_destination_refused(self):
        link=self.md/'slaves'/'p1'
        link.unlink();link.symlink_to(self.disk)
        with self.assertRaisesRegex(ValueError,'mapping changed'):
            p._snapshot(self.root,self.devices)

    def test_changed_observations(self):
        with patch.object(p,'_snapshot',side_effect=[{'a':1},{'a':2}]),self.assertRaisesRegex(ValueError,'changed between'):
            p.topology()

    def test_actual_cli_assessment(self):
        r=p._snapshot(self.root,self.devices)
        graph,q=self.root.parent/'graph.json',self.root.parent/'request.json'
        graph.write_text(json.dumps(r))
        q.write_text(json.dumps(request('linear',['disk0'])))
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(['storage','pool-assess',str(graph),str(q),r['pool_sha256']]),1)
        self.assertFalse(json.loads(out.getvalue())['execution_authorized'])
