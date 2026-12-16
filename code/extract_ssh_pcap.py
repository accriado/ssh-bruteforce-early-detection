"""Auditable SSH-port TCP flow extractor v0.2. No authentication labels inferred.

13 features use TCP PAYLOAD lengths (including zeros), microseconds and sample
standard deviation. Not claimed byte-for-byte equivalent to CICFlowMeter.
Supports Ethernet/VLAN, Linux SLL and raw IPv4 PCAP/PCAPNG; no IP reassembly.
"""
import argparse,csv,json,math,socket,hashlib
from pathlib import Path
from datetime import datetime,timezone
from collections import Counter
import dpkt

FEATURES=['Flow Duration','Tot Fwd Pkts','Tot Bwd Pkts','TotLen Fwd Pkts','TotLen Bwd Pkts','Fwd Pkt Len Mean','Fwd Pkt Len Std','Bwd Pkt Len Mean','Bwd Pkt Len Std','Flow IAT Mean','Flow IAT Std','Flow IAT Max','Flow IAT Min']
class Stats:
 def __init__(self):self.n=0;self.total=0.;self.mean=0.;self.m2=0.;self.minimum=None;self.maximum=None
 def add(self,x):
  self.n+=1;self.total+=x;delta=x-self.mean;self.mean+=delta/self.n;self.m2+=delta*(x-self.mean)
  self.minimum=x if self.minimum is None else min(self.minimum,x);self.maximum=x if self.maximum is None else max(self.maximum,x)
 @property
 def std(self):return math.sqrt(max(0,self.m2/(self.n-1))) if self.n>1 else 0.
class Flow:
 def __init__(self,src,sport,dst,dport,ts,flags,seq):
  self.src,self.sport,self.dst,self.dport=src,sport,dst,dport;self.start=self.end=self.prev=ts
  self.fwd=Stats();self.bwd=Stats();self.iat=Stats();self.fin=set();self.seq=seq
  self.partial_start=not bool(flags&dpkt.tcp.TH_SYN and not flags&dpkt.tcp.TH_ACK);self.out_of_order=0
 def add(self,src,sport,ts,payload_len,flags):
  if self.fwd.n+self.bwd.n:
   delta=(ts-self.prev)*1e6;self.iat.add(delta);self.out_of_order+=int(delta<0)
  self.prev=ts;self.start=min(self.start,ts);self.end=max(self.end,ts)
  direction=0 if (src,sport)==(self.src,self.sport) else 1
  (self.fwd if direction==0 else self.bwd).add(payload_len)
  if flags&dpkt.tcp.TH_FIN:self.fin.add(direction)
 def row(self,reason,number):
  iso=lambda t:datetime.fromtimestamp(t,timezone.utc).isoformat()
  return dict(zip(['flow_id','start_utc','end_utc','src_ip','src_port','dst_ip','dst_port','end_reason','partial_start','out_of_order_packets',*FEATURES],
   [f'flow-{number:08d}',iso(self.start),iso(self.end),self.src,self.sport,self.dst,self.dport,reason,int(self.partial_start),self.out_of_order,
   (self.end-self.start)*1e6,self.fwd.n,self.bwd.n,self.fwd.total,self.bwd.total,self.fwd.mean,self.fwd.std,self.bwd.mean,self.bwd.std,self.iat.mean,self.iat.std,self.iat.maximum or 0,self.iat.minimum or 0]))
def network_packet(buf,linktype):
 if linktype==1:return dpkt.ethernet.Ethernet(buf).data
 if linktype==113:return dpkt.sll.SLL(buf).data
 if linktype in [101,228]:return dpkt.ip.IP(buf) if buf and buf[0]>>4==4 else None
 raise ValueError(f'Unsupported linktype {linktype}')
def extract(path,out,ports=(22,),idle=60.,active=120.):
 if idle<=0 or active<=0:raise ValueError('Timeouts must be positive')
 counts=Counter();flows={};rows=0;payload_bidir=0;partial=0;reason_counts=Counter()
 with open(path,'rb') as f,open(out,'w',newline='') as dest:
  magic=f.read(4);f.seek(0);reader=dpkt.pcapng.Reader(f) if magic==b'\x0a\x0d\x0d\x0a' else dpkt.pcap.Reader(f)
  linktype=reader.datalink();writer=None
  def emit(flow,reason):
   nonlocal writer,rows,payload_bidir,partial
   rows+=1;row=flow.row(reason,rows)
   if writer is None:writer=csv.DictWriter(dest,fieldnames=list(row));writer.writeheader()
   writer.writerow(row);reason_counts[reason]+=1;payload_bidir+=int(flow.fwd.total>0 and flow.bwd.total>0);partial+=int(flow.partial_start)
  try:
   for ts,buf in reader:
    counts['packets_read']+=1;ts=float(ts)
    try:
     ip=network_packet(buf,linktype)
     if not isinstance(ip,dpkt.ip.IP):counts['not_ipv4']+=1;continue
     if ip.p!=6:counts['not_tcp']+=1;continue
     if ip.mf or ip.offset:counts['ipv4_fragment_skipped']+=1;continue
     tcp=ip.data
     if not isinstance(tcp,dpkt.tcp.TCP):counts['not_tcp_object']+=1;continue
     if tcp.sport not in ports and tcp.dport not in ports:counts['other_port']+=1;continue
     counts['selected_packets']+=1
     if len(ip)<ip.len:counts['truncated_selected_packet']+=1;continue
     src,dst=socket.inet_ntoa(ip.src),socket.inet_ntoa(ip.dst)
     endpoints=sorted([(src,tcp.sport),(dst,tcp.dport)]);key=tuple(endpoints)
     flow=flows.get(key)
     reason=None
     if flow:
      if ts-flow.end>idle:reason='idle_timeout'
      elif ts-flow.start>=active:reason='active_timeout'
      elif tcp.flags&dpkt.tcp.TH_SYN and not tcp.flags&dpkt.tcp.TH_ACK and tcp.seq!=flow.seq:reason='new_syn'
     if reason:emit(flow,reason);del flows[key];flow=None
     if flow is None:flow=flows[key]=Flow(src,tcp.sport,dst,tcp.dport,ts,tcp.flags,tcp.seq)
     flow.add(src,tcp.sport,ts,len(tcp.data),tcp.flags)
     if tcp.flags&dpkt.tcp.TH_RST:emit(flow,'rst');del flows[key]
     elif len(flow.fin)==2 and tcp.flags&dpkt.tcp.TH_ACK and not tcp.flags&dpkt.tcp.TH_FIN:emit(flow,'mutual_fin_ack');del flows[key]
    except (dpkt.UnpackError,ValueError,IndexError) as e:
     # Unsupported capture format must fail, not silently skip all packets.
     if str(e).startswith('Unsupported linktype'):raise
     counts['parse_errors']+=1
   capture_status='complete'
  except (dpkt.NeedData,dpkt.UnpackError) as e:
   raise ValueError('Capture file truncated or malformed; extraction not accepted') from e
  for flow in flows.values():emit(flow,'capture_end')
 with open(path,'rb') as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
 return {'extractor':'ssh-payload-flow-v0.2','capture_status':capture_status,'pcap_sha256':sha,'linktype':linktype,
  'ports':list(ports),'idle_timeout_seconds':idle,'active_timeout_seconds':active,'counters':dict(counts),
  'flows':rows,'flows_payload_both_directions':payload_bidir,'partial_start_flows':partial,'end_reasons':dict(reason_counts),
  'limits':['port selection is not protocol verification','no IP fragmentation reassembly','TCP retransmissions counted','not CICFlowMeter-equivalent; both domains must be re-extracted','no labels assigned by this extractor']}
def main():
 p=argparse.ArgumentParser();p.add_argument('--pcap',required=True);p.add_argument('--output',required=True);p.add_argument('--audit',required=True)
 p.add_argument('--port',type=int,action='append');a=p.parse_args()
 report=extract(a.pcap,a.output,tuple(a.port or [22]));Path(a.audit).write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
if __name__=='__main__':main()
