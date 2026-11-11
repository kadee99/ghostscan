"""Parse lab pcaps -> one row per TCP/ICMP packet with header fields + run label."""
import glob, os, pandas as pd
from scapy.all import rdpcap, IP, TCP, ICMP
rows = []
for f in sorted(glob.glob('lab2/ghostscan_data2/*.pcap')):
    run = os.path.basename(f)[:-5]
    for p in rdpcap(f):
        if IP not in p: continue
        ip = p[IP]; r = dict(run=run, t=float(p.time), src=ip.src, dst=ip.dst, proto=ip.proto,
                             ttl=ip.ttl, ipid=ip.id, iplen=ip.len, tos=ip.tos, df=int(bool(ip.flags.DF)), ipchk=ip.chksum or 0)
        if TCP in p:
            t = p[TCP]; fl = int(t.flags)
            mss = next((v for k, v in t.options if k == 'MSS'), 0)
            r.update(sport=t.sport, dport=t.dport, seq=t.seq, ack=t.ack, hdrlen=t.dataofs*4, flags=fl,
                     fin=fl&1, syn=(fl>>1)&1, rst=(fl>>2)&1, psh=(fl>>3)&1, ackf=(fl>>4)&1, urg=(fl>>5)&1, cwr=(fl>>7)&1,
                     win=t.window, tchk=t.chksum or 0, urgp=t.urgptr, mss=mss, tlen=max(ip.len-ip.ihl*4-t.dataofs*4,0))
        rows.append(r)
d = pd.DataFrame(rows).sort_values(['run','t']); d.to_pickle('results/lab2_packets.pkl')
print(d.shape); print(d.groupby('run').agg(pkts=('t','size'), dur=('t', lambda x: round(x.max()-x.min(),1)),
      srcs=('src', lambda s: ','.join(sorted(set(s))))).to_string())
