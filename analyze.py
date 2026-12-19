#!/usr/bin/env python3
"""Analyse hors ligne de PCAP Ethernet/IPv4, sans bibliothèque tierce ni trafic réseau."""
import argparse, collections, csv, datetime, hashlib, ipaddress, json, pathlib, socket, struct

ROOT = pathlib.Path(__file__).resolve().parents[1]
def ip(b): return socket.inet_ntoa(b)
def mac(b): return ':'.join(f'{x:02x}' for x in b)
def u16(b, pos): return struct.unpack_from('!H', b, pos)[0]
def stamp(s): return datetime.datetime.fromtimestamp(s, datetime.timezone.utc).isoformat(timespec='milliseconds')
def dns_name(b, p):
    labels, seen, end = [], set(), None
    while p < len(b):
        if p in seen: raise ValueError('boucle DNS')
        seen.add(p); n = b[p]; p += 1
        if n == 0: return '.'.join(labels).lower(), end if end is not None else p
        if n & 192 == 192:
            if p >= len(b): raise ValueError('pointeur DNS tronqué')
            if end is None: end = p + 1
            p = ((n & 63) << 8) | b[p]
        elif n > 63 or p+n > len(b):
            raise ValueError('label DNS invalide')
        else:
            labels.append(b[p:p+n].decode('ascii', 'replace')); p += n
    raise ValueError('nom DNS tronqué')

def parse_dns(b):
    xid, flags, qd, an, ns, ar = struct.unpack_from('!6H', b)
    p, questions, answers = 12, [], []
    for _ in range(qd):
        name,p = dns_name(b,p); typ,cl = struct.unpack_from('!HH',b,p);p+=4
        questions.append((name,typ))
    for _ in range(an):
        name,p = dns_name(b,p); typ,cl,ttl,size=struct.unpack_from('!HHIH',b,p);p+=10
        if p+size>len(b): raise ValueError('RDATA tronquée')
        if typ==1 and cl==1 and size==4: answers.append((name,ip(b[p:p+size])))
        p+=size
    return xid, bool(flags & 0x8000), questions, answers

def parse_dhcp(b):
    if len(b)<240 or b[236:240]!=bytes.fromhex('63825363'): return None
    if b[0]!=2:return None
    opts={};p=240
    while p<len(b):
        code=b[p];p+=1
        if code==255:break
        if code==0:continue
        if p>=len(b):raise ValueError('option DHCP tronquée')
        n=b[p];p+=1
        if p+n>len(b):raise ValueError('option DHCP invalide')
        opts[code]=b[p:p+n];p+=n
    msg=opts.get(53,b'')
    if not msg or msg[0] not in (2,5,6):return None
    server=ip(opts[54]) if len(opts.get(54,b''))==4 else None
    dns=opts.get(6,b'')
    return {'type':{2:'OFFER',5:'ACK',6:'NAK'}[msg[0]],'server':server,
            'dns':[ip(dns[i:i+4]) for i in range(0,len(dns)-3,4)]}

def packets(path):
    with path.open('rb') as f:
        h=f.read(24)
        kinds={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),
               b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}
        if len(h)!=24 or h[:4] not in kinds:raise ValueError('PCAP classique requis (convertir PCAPNG avec Wireshark)')
        fmt,scale=kinds[h[:4]]
        if struct.unpack_from(fmt+'I',h,20)[0]&0xffff !=1:raise ValueError('PCAP Ethernet requis')
        idx=0
        while (head:=f.read(16)):
            if len(head)!=16:raise ValueError('entête de trame tronquée')
            sec,sub,n,orig=struct.unpack(fmt+'IIII',head)
            if n>16*1024*1024:raise ValueError('taille de trame excessive')
            b=f.read(n);idx+=1
            if len(b)!=n:raise ValueError('trame tronquée')
            yield idx,sec+sub/scale,b

def analyze(path, cfg):
    counts=collections.Counter(); events=[]; dns_transactions=set(); start=end=None; arp_pairs=collections.Counter()
    domain=cfg['domain'].lower().rstrip('.'); victim=cfg['victim']; resolver=cfg['resolver']
    def event(kind,src,dst,sm,dm,detail,level='Élevé'):
        events.append(dict(capture=path.name,frame=i,time=stamp(t),type=kind,severity=level,
                           src_ip=src,dst_ip=dst,src_mac=sm,dst_mac=dm,detail=detail))
    for i,t,b in packets(path):
        if start is None:start=t
        end=t;counts['frames']+=1
        try:
            if len(b)<14:raise ValueError('Ethernet tronqué')
            dm,sm=mac(b[:6]),mac(b[6:12]); et=u16(b,12); pos=14
            while et in (0x8100,0x88a8):
                et=u16(b,pos+2);pos+=4
            if et==0x806:
                counts['arp']+=1;a=b[pos:]
                if len(a)<28 or a[:6]!=b'\x00\x01\x08\x00\x06\x04':continue
                op=u16(a,6);sha=mac(a[8:14]);spa=ip(a[14:18]);tpa=ip(a[24:28])
                if op in (1,2):arp_pairs[(spa,sha)]+=1
                expected=cfg['trusted_mac'].get(spa)
                if op in (1,2) and expected and sha!=expected.lower():
                    event('ARP spoofing',spa,tpa,sm,dm,f'MAC annoncée {sha} ; MAC attendue {expected}')
                continue
            if et!=0x800:continue
            a=b[pos:];ihl=(a[0]&15)*4
            if len(a)<20 or ihl<20 or a[0]>>4!=4:raise ValueError('IPv4 invalide')
            if a[9]!=17 or u16(a,6)&0x3fff:continue
            src,dst=ip(a[12:16]),ip(a[16:20]);sp,dp,length,_=struct.unpack_from('!4H',a,ihl)
            if length<8 or ihl+length>len(a):raise ValueError('UDP tronqué')
            payload=a[ihl+8:ihl+length]
            if 53 in (sp,dp):
                counts['dns']+=1
                xid,response,questions,answers=parse_dns(payload)
                if response:
                    counts['dns_responses']+=1
                    if dst==victim and sp==53 and src!=resolver:
                        event('DNS non autorisé',src,dst,sm,dm,f'Serveur attendu : {resolver}')
                    for name,addr in answers:
                        if name!=domain or dst!=victim:continue
                        if addr==cfg['web']:counts['dns_legitimate_a']+=1
                        else:
                            counts['dns_unexpected_a']+=1
                            dns_transactions.add((dst,dp,xid,name,addr))
                            event('DNS spoofing',src,dst,sm,dm,f'{name} -> {addr} ; attendu {cfg["web"]} ; ID {xid}, port {dp}','Critique')
            if (sp,dp)==(67,68):
                data=parse_dhcp(payload)
                if data is None:continue
                counts['dhcp_server_messages']+=1
                if src not in cfg['authorized_dhcp'] or (data['server'] and data['server'] not in cfg['authorized_dhcp']) or any(x!=resolver for x in data['dns']):
                    event('Rogue DHCP',src,dst,sm,dm,f'{data["type"]} ; serveur {data["server"] or src} ; DNS {", ".join(data["dns"]) or "non spécifié"}')
        except (ValueError, IndexError,struct.error,OSError):
            counts['parse_errors']+=1
    return {'file':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'start':stamp(start) if start is not None else None,
            'end':stamp(end) if end is not None else None,'counts':dict(counts),'alert_count':len(events),
            'distinct_dns_transactions':len(dns_transactions),'arp_pairs':[dict(ip=k[0],mac=k[1],frames=v) for k,v in sorted(arp_pairs.items())]},events

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('pcap',nargs='*',type=pathlib.Path)
    ap.add_argument('--baseline',type=pathlib.Path,default=ROOT/'baseline.json')
    ap.add_argument('--output',type=pathlib.Path,default=ROOT/'results')
    args=ap.parse_args()
    cfg=json.loads(args.baseline.read_text(encoding='utf-8'));files=args.pcap or sorted((ROOT.parent/'captures').glob('*.pcap'))
    if not files:ap.error('aucune capture PCAP')
    results,events=[],[]
    for f in files:
        stats,alerts=analyze(f,cfg);results.append(stats);events.extend(alerts)
    events.sort(key=lambda x:(x['time'],x['capture'],x['frame'],x['type']))
    aggregate=collections.Counter(e['type'] for e in events)
    summary={'baseline':cfg,'captures':results,'total_frames':sum(x['counts'].get('frames',0) for x in results),
             'total_alerts':len(events),'by_type':dict(aggregate),'events':events,
             'note':'Alertes par trame et signature, pas nombre d’attaques indépendantes. Détection Python hors ligne, pas logs Suricata.'}
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
    cols=['capture','frame','time','type','severity','src_ip','dst_ip','src_mac','dst_mac','detail']
    with (args.output/'alerts.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows(events)
    print(json.dumps({k:v for k,v in summary.items() if k not in ('events','baseline')},ensure_ascii=False,indent=2))
if __name__=='__main__':main()
