"""Build an incremental update from two signed Yinqi APKs. Never pushes files."""
from pathlib import Path
import argparse, shutil, gzip, hashlib, json, os, re, struct, subprocess, zipfile

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(file):
    with file.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()

def signed_info(apk, tools):
    def read(*args):
        return subprocess.check_output(list(map(str,args)), encoding="utf-8",errors="replace")
    sig = read(tools/"jdk/bin/java.exe","-jar",tools/"build-tools/lib/apksigner.jar",
               "verify","--print-certs",apk)
    pins = re.findall(r"certificate SHA-256 digest: ([a-f0-9]{64})",sig)
    need(len(pins)==1,"single signing certificate required")
    info = read(tools/"build-tools/aapt2.exe","dump","badging",apk)
    ident = re.search(r"package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'",info)
    need(ident and (("application-debuggable" in info)==ident[1].endswith("fulllab")),"invalid build")
    return ident[1],int(ident[2]),ident[3],pins[0]

def offset(file, item):
    file.seek(item.header_offset)
    header=file.read(30)
    need(header[:4]==b'PK\x03\x04',"bad ZIP header")
    pos=item.header_offset+30+sum(struct.unpack_from("<HH",header,26))
    file.seek(pos)
    return pos

def directory_entries(file,z):
    file.seek(z.start_dir)
    for item in z.infolist():
        pos=file.tell()
        h=file.read(46)
        need(h[:4]==b"PK\x01\x02","bad central record")
        tail=file.read(sum(struct.unpack_from("<HHH",h,28)))
        yield item.filename,pos,h+tail

def combine(chunks):
    last=None
    for src,dest,n in chunks:
        if last and dest==last[1]+last[2] and ((last[0]==src==-1) or (last[0]>=0 and src==last[0]+last[2])):
            last=(last[0],last[1],last[2]+n)
        else:
            if last: yield last
            last=(src,dest,n)
    if last: yield last

def instructions(base,target,public,approved=()):
    with base.open("rb") as old,target.open("rb") as new,zipfile.ZipFile(base) as z1,zipfile.ZipFile(target) as z2:
        known={}
        local_headers={}
        for item in z1.infolist():
            pos=offset(old,item)
            digest=hashlib.sha256(old.read(item.compress_size)).digest()
            known[(item.compress_size,digest)]=pos
            old.seek(item.header_offset)
            local_headers[old.read(pos-item.header_offset)]=item.header_offset
        p=0
        for item in sorted(z2.infolist(),key=lambda e:e.header_offset):
            pos=offset(new,item)
            n=item.compress_size
            digest=hashlib.sha256(new.read(n)).digest()
            at=known.get((n,digest))
            if item.header_offset>p: yield (-1,p,item.header_offset-p)
            new.seek(item.header_offset)
            header=new.read(pos-item.header_offset)
            yield (local_headers.get(header,-1),item.header_offset,len(header))
            p=pos
            if at is None:
                if public:
                    need(item.filename in ("classes.dex","AndroidManifest.xml","resources.arsc","assets/game/index.html") or
                         item.filename.startswith(("res/","META-INF/","assets/game/__app/")) or
                         (item.filename.startswith("assets/game/assets/") and item.filename.endswith((".js",".css")) and
                          hashlib.sha256(z2.read(item)).hexdigest() in approved),
                         "Review private changes before distribution: "+item.filename)
                print("new:",item.filename,n)
                continue
            if pos>p: yield (-1,p,pos-p)
            if n: yield (at,pos,n)
            p=pos+n
        if p<z2.start_dir: yield (-1,p,z2.start_dir-p)
        directory={name:(pos,data) for name,pos,data in directory_entries(old,z1)}
        for name,pos,data in directory_entries(new,z2):
            at,prior=directory.get(name,(-1,b""))
            if data==prior: yield (at,pos,len(data))
            elif prior[46:]==data[46:] and len(data)>46:
                yield (-1,pos,46)
                yield (at+46,pos+46,len(data)-46)
            else: yield (-1,pos,len(data))
            p=pos+len(data)
        if p<target.stat().st_size: yield (-1,p,target.stat().st_size-p)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base",type=Path)
    parser.add_argument("target",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--notes",required=True)
    parser.add_argument("--previous",type=Path,help="Existing stable.json to keep upgrade paths")
    parser.add_argument("--lab",action="store_true")
    parser.add_argument("--reviewed-web-sha256",action="append",default=[],help="Permit only an individually reviewed public JS/CSS asset by SHA-256")
    args=parser.parse_args()
    tools=Path(os.environ.get("YQ_TOOLS",r"E:\YQAndroidTools"))
    base,target=args.base.absolute(),args.target.absolute()
    pkg,old,_,pin=signed_info(base,tools)
    app,code,title,signature=signed_info(target,tools)
    need(pkg==app=="app.yinqi.android."+("fulllab" if args.lab else "full"),"wrong package")
    need(signature==pin and code>old and target.stat().st_size<=1073741824,"incompatible APK")
    steps=[]
    if args.previous:
        prior=json.loads(args.previous.read_text("utf-8"))
        need(prior["format"]==1 and prior["package"]==pkg and prior["latest"]==old,"wrong previous channel")
        steps.extend(prior["steps"])
        need(all(step["sha256"]==sha(base) for step in steps if step["code"]==old),"different starting APK")
    ops=list(combine(instructions(base,target,not args.lab,args.reviewed_web_sha256)))
    need(len(ops)<=75000,"too many pieces")
    args.out.mkdir(parents=True,exist_ok=False)
    for step in steps:
        name=step["patch"]
        need(re.fullmatch(r"[a-f0-9]{64}",name),"bad previous patch name")
        file=args.previous.parent/(name+".gz")
        need(file.is_file() and file.stat().st_size==step["length"] and sha(file)==name,"missing earlier patch")
        shutil.copyfile(file,args.out/file.name)
    tmp=args.out/"new.gz"
    with tmp.open("xb") as raw,gzip.GzipFile(filename="",fileobj=raw,mode="wb",mtime=0,compresslevel=9) as f,target.open("rb") as new:
        f.write(struct.pack(">4si",b"YQQ1",len(ops)))
        for src,dest,n in ops:
            f.write(struct.pack(">ii",src,n))
            if src==-1:
                new.seek(dest)
                f.write(new.read(n))
    size=tmp.stat().st_size
    need(size<=90000000,"increment too large")
    # Read the compressed instructions again and compare the exact resulting APK hash.
    result=hashlib.sha256()
    with gzip.open(tmp) as f,base.open("rb") as old_file:
        need(f.read(8)==struct.pack(">4si",b"YQQ1",len(ops)),"header")
        for src,dest,n in ops:
            need(f.read(8)==struct.pack(">ii",src,n),"invalid instruction")
            if src>=0:old_file.seek(src)
            data=(f if src==-1 else old_file).read(n)
            need(len(data)==n,"truncated data")
            result.update(data)
        need(not f.read(1),"trailing data")
    need(result.hexdigest()==sha(target),"failed reconstruction")
    digest=sha(tmp)
    tmp.rename(args.out/(digest+".gz"))
    steps.append({"from":old,"code":code,"version":title,"bytes":target.stat().st_size,"sha256":result.hexdigest(),
                  "base":sha(base),"patch":digest,"length":size,"notes":args.notes})
    summary=json.dumps({"format":1,"package":app,"latest":code,"steps":steps},ensure_ascii=False,indent=2)+"\n"
    need(len(summary.encode())<=65536,"manifest full")
    (args.out/"stable.json").write_text(summary,encoding="utf-8",newline="\n")
    print("verified:",old,code,result.hexdigest(),size,digest)
if __name__=="__main__": main()
