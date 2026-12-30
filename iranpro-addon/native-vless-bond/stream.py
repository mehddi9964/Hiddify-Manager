"""IPB3: bounded cooperative multipath byte stream, independent of app IPB2.

A surviving TLS lane can retransmit unacknowledged chunks; no data is committed
twice. The receiver acknowledges only contiguous bytes accepted by its TCP writer.
"""
import asyncio
from collections import OrderedDict
from dataclasses import dataclass, field
import struct
import time

CHUNK=16384
WINDOW=256*1024
HEADER=struct.Struct("!BQI")
DATA,ACK,FIN,FIN_ACK=1,2,3,4
IDLE=180

async def close(w):
    w.close()
    try:await asyncio.wait_for(w.wait_closed(),1)
    except Exception:pass

@dataclass
class Pending:
    data:bytes
    lane:int=-1
    sent:float=0
    tries:int=0

@dataclass
class Lane:
    index:int
    reader:asyncio.StreamReader
    writer:asyncio.StreamWriter
    queue:asyncio.Queue=field(default_factory=lambda:asyncio.Queue(maxsize=8))
    healthy:bool=True
    rtt:float=.15

class Stream:
    def __init__(self,reader,writer,window=WINDOW,idle=IDLE):
        self.reader=reader; self.writer=writer; self.window=window; self.idle=idle
        self.lanes={};self.tasks=set();self.running=False
        self.wake=asyncio.Event();self.done=asyncio.Event()
        self.pending=OrderedDict();self.sent=0;self.acked=0
        self.recv_next=0;self.reorder={};self.reorder_bytes=0
        self.fin_out=False;self.fin_out_ack=False;self.fin_at=None;self.fin_in=False
        self.fin_sent=0.;self.fin_lane=-1;self.ack_dirty=False;self.fin_dirty=False
        self.last=time.monotonic();self.turn=0;self.failed=None
        self.receive_lock=asyncio.Lock()
        self.metrics={"sent_bytes":[0,0],"retransmits":0,"lane_failures":0,"peak_pending":0,"peak_reorder":0}
    def task(self,coro):
        t=asyncio.create_task(coro);self.tasks.add(t)
        def finished(task):
            self.tasks.discard(task)
            if task.cancelled():return
            error=task.exception()
            if error is not None and not self.done.is_set():
                self.failed=error
                self.done.set();self.wake.set()
        t.add_done_callback(finished)
        return t
    def add_lane(self,index,r,w):
        if self.done.is_set() or index not in (0,1) or index in self.lanes:
            return False
        lane=Lane(index,r,w)
        w.transport.set_write_buffer_limits(high=CHUNK*4,low=CHUNK)
        self.lanes[index]=lane
        if self.running:self.start_lane(lane)
        self.wake.set()
        return True
    def start_lane(self,lane):
        self.task(self.lane_write(lane));self.task(self.lane_read(lane))
    def lose(self,lane):
        if not lane.healthy:return
        lane.healthy=False;lane.writer.close()
        self.metrics["lane_failures"]+=1
        for p in self.pending.values():
            if p.lane==lane.index:p.sent=0
        if self.fin_lane==lane.index:self.fin_sent=0
        # The last ACK/FIN_ACK may have been queued on the dead lane.
        self.ack_dirty=True;self.fin_dirty=self.fin_in
        self.wake.set()
    def choose(self,control=False,avoid=-1):
        pool=[l for l in self.lanes.values() if l.healthy and l.queue.qsize()<(8 if control else 5)]
        if not pool:return None
        # Prefer shorter queues, then alternate equivalent paths; RTT only
        # breaks sustained skew. Avoid a timed-out lane when possible.
        pool.sort(key=lambda l:(l.index==avoid,l.queue.qsize(),l.rtt//.15,(l.index-self.turn)%2))
        lane=pool[0];self.turn=(lane.index+1)%2
        return lane
    def send(self,typ,seq,data=b"",avoid=-1):
        lane=self.choose(typ!=DATA,avoid)
        if lane is None:return None
        lane.queue.put_nowait(HEADER.pack(typ,seq,len(data))+data)
        if typ==DATA:self.metrics["sent_bytes"][lane.index]+=len(data)
        return lane
    async def lane_write(self,lane):
        try:
            while lane.healthy:
                frame=await lane.queue.get()
                if lane.writer.is_closing():
                    self.lose(lane)
                    return
                try:
                    lane.writer.write(frame)
                    await asyncio.wait_for(lane.writer.drain(),8)
                except AttributeError:
                    # asyncio SSL transport can detach its protocol between
                    # abort() and a queued writer callback.
                    self.lose(lane)
                    return
                self.wake.set()
        except (OSError,ConnectionError,asyncio.TimeoutError):self.lose(lane)
    async def lane_read(self,lane):
        try:
            while lane.healthy:
                typ,seq,n=HEADER.unpack(await lane.reader.readexactly(HEADER.size))
                if (typ==DATA and not 0<n<=CHUNK) or (typ!=DATA and (n or typ not in (ACK,FIN,FIN_ACK))):
                    raise ValueError("invalid frame")
                data=await asyncio.wait_for(lane.reader.readexactly(n),8) if n else b""
                self.last=time.monotonic()
                if typ==ACK:self.accept_ack(seq)
                elif typ==FIN_ACK:
                    if not self.fin_out or seq!=self.sent:raise ValueError("invalid FIN acknowledgement")
                    self.fin_out_ack=True;self.accept_ack(seq)
                else:await self.receive(typ,seq,data)
                self.wake.set()
        except (OSError,ConnectionError,asyncio.IncompleteReadError,asyncio.TimeoutError):
            self.lose(lane)
        except ValueError as e:
            self.failed=e;self.done.set();self.wake.set()
    def accept_ack(self,seq):
        if seq<=self.acked:return
        if seq>self.sent or not any(off+len(p.data)==seq for off,p in self.pending.items()):
            raise ValueError("invalid cumulative ACK")
        now=time.monotonic()
        while self.pending:
            off,p=next(iter(self.pending.items()))
            if off+len(p.data)>seq:break
            if p.tries==1 and p.sent and p.lane in self.lanes:
                l=self.lanes[p.lane];l.rtt=max(.02,min(3,l.rtt*.8+(now-p.sent)*.2))
            self.pending.popitem(last=False)
        self.acked=seq
    async def receive(self,typ,seq,data):
        async with self.receive_lock:
            if typ==FIN:
                if seq<self.recv_next or seq>self.recv_next+self.window or (self.fin_at is not None and self.fin_at!=seq):
                    raise ValueError("invalid FIN")
                self.fin_at=seq
            elif seq+len(data)<=self.recv_next:
                self.ack_dirty=True
                return
            elif seq<self.recv_next or seq+len(data)>self.recv_next+self.window:
                raise ValueError("receive window")
            elif self.fin_at is not None and seq+len(data)>self.fin_at:
                raise ValueError("data after FIN")
            else:
                prior=self.reorder.get(seq)
                if prior is not None and prior!=data:raise ValueError("duplicate mismatch")
                if prior is None:
                    if self.reorder_bytes+len(data)>self.window or any(seq<off+len(b) and off<seq+len(data) for off,b in self.reorder.items()):
                        raise ValueError("overlap/window")
                    self.reorder[seq]=data;self.reorder_bytes+=len(data)
                    self.metrics["peak_reorder"]=max(self.metrics["peak_reorder"],self.reorder_bytes)
                while self.recv_next in self.reorder:
                    b=self.reorder.pop(self.recv_next);self.reorder_bytes-=len(b)
                    self.writer.write(b);self.recv_next+=len(b)
                await asyncio.wait_for(self.writer.drain(),30)
                self.ack_dirty=True
            if self.fin_at==self.recv_next and not self.fin_in:
                if self.writer.can_write_eof():
                    self.writer.write_eof();await asyncio.wait_for(self.writer.drain(),30)
                self.fin_in=True
            if self.fin_in:self.fin_dirty=True
    async def source(self):
        try:
            while not self.done.is_set():
                if self.sent-self.acked>=self.window:
                    self.wake.clear()
                    try:await asyncio.wait_for(self.wake.wait(),.2)
                    except asyncio.TimeoutError:pass
                    continue
                data=await self.reader.read(min(CHUNK,self.window-(self.sent-self.acked)))
                if not data:
                    self.fin_out=True;self.wake.set();return
                off=self.sent;self.sent+=len(data);self.pending[off]=Pending(data)
                self.metrics["peak_pending"]=max(self.metrics["peak_pending"],self.sent-self.acked)
                self.last=time.monotonic();self.wake.set()
                # Yield to the scheduler; no unbounded write buffer.
                await asyncio.sleep(0)
        except (OSError,ConnectionError):
            self.failed=OSError("local socket closed");self.done.set();self.wake.set()
    async def schedule(self):
        while not self.done.is_set():
            now=time.monotonic()
            if now-self.last>self.idle:
                self.failed=TimeoutError("idle timeout");break
            if self.lanes and not any(l.healthy for l in self.lanes.values()):
                # A lane may still be attaching during the short startup interval.
                if now-self.last>3:self.failed=ConnectionError("all paths lost");break
            if self.ack_dirty and self.send(ACK,self.recv_next):self.ack_dirty=False
            if self.fin_dirty and self.send(FIN_ACK,self.recv_next):self.fin_dirty=False
            for off,p in self.pending.items():
                old=self.lanes.get(p.lane)
                rto=max(.65,min(4,4*(old.rtt if old else .15)))
                if p.sent and now-p.sent<rto:continue
                l=self.send(DATA,off,p.data,avoid=p.lane if p.tries else -1)
                if l is None:break
                if p.tries:self.metrics["retransmits"]+=1
                p.sent=now;p.lane=l.index;p.tries+=1
            if self.fin_out and not self.fin_out_ack and (not self.fin_sent or now-self.fin_sent>1):
                l=self.send(FIN,self.sent,avoid=self.fin_lane)
                if l:self.fin_sent=now;self.fin_lane=l.index
            if self.fin_in and self.fin_out_ack and not self.fin_dirty:
                # Allow queued ACKs to flush; peer may need the FIN_ACK.
                if all(l.queue.empty() for l in self.lanes.values() if l.healthy):
                    await asyncio.sleep(.2);break
            self.wake.clear()
            try:await asyncio.wait_for(self.wake.wait(),.04)
            except asyncio.TimeoutError:pass
        self.done.set()
    async def run(self):
        self.running=True
        for l in self.lanes.values():self.start_lane(l)
        self.task(self.source())
        scheduler=self.task(self.schedule())
        try:
            await self.done.wait()
            if self.failed:raise self.failed
        finally:
            self.done.set()
            tasks=list(self.tasks)
            for t in tasks:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            await asyncio.gather(*(close(l.writer) for l in self.lanes.values()),return_exceptions=True)
            await close(self.writer)
