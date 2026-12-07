import pathlib,struct,lzma,json,sys,argparse,hashlib
parser=argparse.ArgumentParser(description='Read-only extractor for the two analyzed AC/AP images; no firmware is executed.')
parser.add_argument('firmware',type=pathlib.Path)
parser.add_argument('--output',type=pathlib.Path,required=True,help='A new output directory; must not already exist')
args=parser.parse_args()
src=args.firmware;data=src.read_bytes()
known={'7a05d71316f6ae3deda105415efea5680b90534ae1b529a2def5c221b6020793':0x270200,'1da564e60eb3402a3e9cd5f67515c7de00890448a5373dc77fae9302e49ec92a':0x980400}
sha=hashlib.sha256(data).hexdigest()
if sha not in known: parser.error('Unrecognized firmware SHA-256; only the two analyzed images are supported')
base=known[sha];b=data[base:]
s=struct.unpack_from('<5I6H8Q',b)
blocksize=s[3]; root=s[11]; inodebase=s[15]; dirbase=s[16]; fragbase=s[17]
args.output.mkdir(parents=True,exist_ok=False)
out=args.output/'rootfs';out.mkdir()
cache={}
def meta(pos):
    if pos not in cache:
        n=struct.unpack_from('<H',b,pos)[0]; raw=b[pos+2:pos+2+(n&0x7fff)]
        cache[pos]=(raw if n&0x8000 else lzma.decompress(raw),pos+2+(n&0x7fff))
    return cache[pos]
def readmeta(pos,offset,n):
    result=b''
    while n:
        d,nxt=meta(pos)
        if offset>=len(d): offset-=len(d);pos=nxt;continue
        chunk=d[offset:offset+n];result+=chunk;n-=len(chunk);pos=nxt;offset=0
    return result
def inode(ref):
    pos=inodebase+(ref>>16);off=ref&65535
    hdr=readmeta(pos,off,16);typ,mode,uid,gid,mtime,num=struct.unpack('<4H2I',hdr)
    def r(n):return readmeta(pos,off+16,n)
    obj=dict(type=typ,mode=mode,number=num)
    if typ==1:
        start,nlink,size,offset,parent=struct.unpack('<IIHHI',r(16));obj.update(start=start,size=size-3,offset=offset)
    elif typ==8:
        nlink,size,start,parent,icount,offset,xattr=struct.unpack('<4I2H I',r(24));obj.update(start=start,size=size-3,offset=offset)
    elif typ in (2,9):
        if typ==2:start,frag,offset,size=struct.unpack('<4I',r(16));extra=16
        else:start,size,sparse,nlink,frag,offset,xattr=struct.unpack('<3Q4I',r(40));extra=40
        count=(size//blocksize)+(1 if size%blocksize and frag==0xffffffff else 0)
        obj.update(start=start,size=size,fragment=frag,offset=offset,blocks=struct.unpack('<'+'I'*count,readmeta(pos,off+16+extra,count*4)))
    elif typ in (3,10):
        nlink,size=struct.unpack('<II',r(8));obj['target']=readmeta(pos,off+24,size).decode(errors='replace')
    return obj
def fragment(i):
    ptr=struct.unpack_from('<Q',b,fragbase+(i//512)*8)[0]
    start,size,_=struct.unpack('<QII',readmeta(ptr,(i%512)*16,16));raw=b[start:start+(size&0xffffff)]
    return raw if size&0x1000000 else lzma.decompress(raw)
records=[]
def walk(ref,path):
    obj=inode(ref);records.append(dict(path=path,**obj));target=out/path
    if obj['type'] in (1,8):
        target.mkdir(exist_ok=True)
        d=readmeta(dirbase+obj['start'],obj['offset'],obj['size']);i=0
        while i<len(d):
            count,start,num=struct.unpack_from('<III',d,i);i+=12
            for _ in range(count+1):
                off,delta,typ,size=struct.unpack_from('<HhHH',d,i);i+=8
                name=d[i:i+size+1].decode();i+=size+1
                if name in ('.','..') or '/' in name:raise ValueError(name)
                walk((start<<16)|off,str(pathlib.PurePosixPath(path)/name))
    elif obj['type'] in (2,9):
        contents=bytearray();start=obj['start']
        for size in obj['blocks']:
            if size==0:contents.extend(bytes(min(blocksize,obj['size']-len(contents))));continue
            raw=b[start:start+(size&0xffffff)];start+=size&0xffffff
            contents.extend(raw if size&0x1000000 else lzma.decompress(raw))
        if obj['fragment']!=0xffffffff and len(contents)<obj['size']:
            contents.extend(fragment(obj['fragment'])[obj['offset']:obj['offset']+obj['size']-len(contents)])
        assert len(contents)==obj['size'],(path,len(contents),obj['size'])
        target.write_bytes(contents)
walk(root,'')
(args.output/'inventory.json').write_text(json.dumps(records,indent=2))
print('EXTRACTED',len(records),'entries to',out,'symlinks recorded only')
