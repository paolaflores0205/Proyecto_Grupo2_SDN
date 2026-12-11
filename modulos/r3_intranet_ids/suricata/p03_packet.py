"""Lotes identificados y PCAP selectivo: solo escribe marcadores G2P02."""
import argparse
import json
import re
import socket
import struct
import threading
import time
from pathlib import Path

MAGIC=b'G2P02|'
def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(struct.unpack('!'+str(len(data)//2)+'H',data))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535

def send(args):
    src=socket.inet_aton(args.src);dst=socket.inet_aton(args.dst)
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as s:
        s.bind((args.interface,0));smac=s.getsockname()[4];dmac=bytes.fromhex(args.mac.replace(':',''))
        for batch in (1,2,3):
            for index in range(100):
                payload=f'G2P02|{args.case}|{batch}|{index:03d}|'.encode()+b'x'*32
                port=40000+batch*100+index
                if args.proto=='UDP':
                    proto=17;length=8+len(payload);header=struct.pack('!HHHH',port,args.port,length,0)
                    pseudo=src+dst+struct.pack('!BBH',0,proto,length)
                    header=struct.pack('!HHHH',port,args.port,length,checksum(pseudo+header+payload) or 65535)
                else:
                    proto=6;header=struct.pack('!HHLLBBHHH',port,args.port,batch*1000+index,0,80,2,4096,0,0)
                    pseudo=src+dst+struct.pack('!BBH',0,proto,len(header)+len(payload));value=checksum(pseudo+header+payload)
                    header=struct.pack('!HHLLBBHHH',port,args.port,batch*1000+index,0,80,2,4096,value,0)
                total=20+len(header)+len(payload);ip=struct.pack('!BBHHHBBH4s4s',69,0,total,batch*100+index,0,64,proto,0,src,dst)
                ip=struct.pack('!BBHHHBBH4s4s',69,0,total,batch*100+index,0,64,proto,checksum(ip),src,dst)
                s.send(dmac+smac+b'\x08\x00'+ip+header+payload);time.sleep(.005)
    print(json.dumps({'case':args.case,'batches':3,'packets_per_batch':100,'sent':300}))

def capture(args):
    folder=Path(args.output);folder.mkdir(parents=True,exist_ok=True);errors=[];ready=[];counts={}
    def worker(interface):
        try:
            with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as s, (folder/(interface+'.pcap')).open('wb') as f:
                s.bind((interface,0));s.settimeout(.5)
                f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1));f.flush();ready.append(interface);counts[interface]=0
                end=time.monotonic()+150
                while time.monotonic()<end and not Path(args.stop).exists():
                    try:data=s.recv(65535)
                    except socket.timeout:continue
                    # No se guardan otros paquetes del laboratorio.
                    if MAGIC not in data:continue
                    now=time.time();sec=int(now);f.write(struct.pack('<IIII',sec,int((now-sec)*1e6),len(data),len(data))+data);f.flush();counts[interface]+=1
        except Exception as exc:errors.append({'interface':interface,'error':type(exc).__name__})
    workers=[threading.Thread(target=worker,args=(i,)) for i in args.interfaces]
    for t in workers:t.start()
    until=time.monotonic()+5
    while len(ready)<len(workers) and not errors and time.monotonic()<until:time.sleep(.05)
    (folder/'ready.json').write_text(json.dumps({'interfaces':ready,'errors':errors}))
    for t in workers:t.join()
    (folder/'counts.json').write_text(json.dumps({'counts':counts,'errors':errors}))
    if errors:raise RuntimeError('Error de captura')

if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='action',required=True)
    q=sub.add_parser('send');q.add_argument('--interface',default='ens4');q.add_argument('--src',required=True);q.add_argument('--dst',required=True);q.add_argument('--mac',required=True);q.add_argument('--proto',choices=['UDP','TCP'],required=True);q.add_argument('--port',type=int,required=True);q.add_argument('--case',required=True)
    q=sub.add_parser('capture');q.add_argument('--interfaces',nargs='+',required=True);q.add_argument('--output',required=True);q.add_argument('--stop',required=True)
    a=p.parse_args();send(a) if a.action=='send' else capture(a)
