"""Read-only UBI/UBIFS candidate reader. No links, device nodes or archive paths created."""
import json
import sys
from pathlib import Path
from package_scan import MIB, MAX_ELF, MAX_ENTRIES, interesting, safe_name, MARKERS
from deep_scan import elf_metadata, config_candidate, config_metadata, FDT_MAGIC, find_fdts

def collect(fs,prefix,out,report):
    from ubireader.ubifs import walk
    from ubireader.ubifs.defines import UBIFS_ITYPE_DIR, UBIFS_ITYPE_REG
    from ubireader.ubifs.misc import process_reg_file
    inodes={};bad=[]
    walk.index(fs,fs.master_node.root_lnum,fs.master_node.root_offs,inodes,bad)
    if bad: report["errors"].append(f"UBIFS index reports {len(bad)} bad blocks")
    if 1 not in inodes: raise ValueError("UBIFS root inode missing")
    work=[(1,prefix,0)];seen=set();candidates=[];visited=0
    while work:
        ino,base,depth=work.pop()
        if ino in seen or depth>64: continue
        seen.add(ino)
        for dent in inodes.get(ino,{}).get("dent",[]):
            visited+=1
            if visited>MAX_ENTRIES: raise ValueError("UBIFS entry limit")
            name=dent.name
            if not isinstance(name,str): name=name.decode("utf-8","replace")
            if "/" in name or not safe_name(name): continue
            path=base+"/"+name
            inode=inodes.get(dent.inum,{})
            if dent.type==UBIFS_ITYPE_DIR: work.append((dent.inum,path,depth+1))
            elif dent.type==UBIFS_ITYPE_REG and "ino" in inode:
                size=inode["ino"].size
                if len(report["members"])>=MAX_ENTRIES: raise ValueError("UBIFS member limit")
                member=dict(path=path,size=size,format="file")
                report["members"].append(member)
                if 4<=size<=MAX_ELF:
                    priority=0 if interesting(path) or config_candidate(path) else 1 if "/bin/" in path or "/sbin/" in path or ".so" in name else 2
                    candidates.append((priority,path,inode,member))
                elif size>MAX_ELF:member["inspection"]="size limit"
    scanned=0
    for _,path,inode,member in sorted(candidates,key=lambda x:(x[0],x[1])):
        if report["bytes"]+member["size"]>512*MIB:
            member["inspection"]="byte budget reached"
            report["skipped"]+=1
            continue
        try:
            report["bytes"]+=member["size"]
            data=process_reg_file(fs,inode,path,inodes)
            if len(data)!=member["size"]: raise ValueError("UBIFS file size mismatch")
            if data.startswith(b"\x7fELF"):
                member["format"]="elf"
                member["elf"]=elf_metadata(data)
                if interesting(path) or MARKERS.search(data):
                    if report["count"]<64:
                        name="file-"+str(report["count"]);(out/name).write_bytes(data)
                        member["file"]=name;report["count"]+=1
                    else:report["detail_skipped"]+=1
            elif config_candidate(path) and len(data)<=256*1024:
                member["config"]=config_metadata(data)
            elif data.startswith(FDT_MAGIC) or path.lower().endswith((".dtb",".dtbo")):
                trees=find_fdts(data)
                if trees:member["format"]="dtb";member["device_trees"]=trees
            scanned+=1
        except Exception as exc:
            if len(report["errors"])<100: report["errors"].append(f"{path}: {exc}"[:500])

def main(path,out):
    report=dict(members=[],errors=[],bytes=0,count=0,skipped=0,detail_skipped=0)
    try:
        from ubireader.ubi import ubi
        from ubireader.ubifs import ubifs
        from ubireader.ubi_io import ubi_file, leb_virtual_file
        from ubireader.utils import guess_leb_size, guess_peb_size
        with path.open("rb") as f: is_ubi=f.read(4)==b"UBI#"
        block=guess_peb_size(str(path)) if is_ubi else guess_leb_size(str(path))
        if not block or not 4096<=block<=4*MIB: raise ValueError("Could not establish UBI/UBIFS eraseblock size")
        reader=ubi_file(str(path),block,0,None)
        try:
            if is_ubi:
                container=ubi(reader)
                for i,image in enumerate(container.images):
                    for j,volume in enumerate(image.volumes.values()):
                        blocks=volume.get_blocks(container.blocks)
                        if not blocks: continue
                        try:
                            fs=ubifs(leb_virtual_file(container,blocks))
                            collect(fs,f"image-{i}/volume-{j}",out,report)
                        except (Exception,SystemExit) as exc:
                            report["errors"].append(f"image-{i}/volume-{j}: {exc}")
            else: collect(ubifs(reader),"rootfs",out,report)
        finally: reader.close()
    except (Exception,SystemExit) as exc:
        report["errors"].append(f"UBI/UBIFS reader: {exc}")
    if report["skipped"]:report["errors"].append(f"UBIFS light inspection byte budget: {report['skipped']} members not read")
    if report["detail_skipped"]:report["errors"].append(f"UBIFS detail artifact cap: {report['detail_skipped']} selected ELFs only lightly inspected")
    (out/"report.json").write_text(json.dumps(report))
    return bool(report["errors"])

if __name__=="__main__":
    raise SystemExit(main(Path(sys.argv[1]),Path(sys.argv[2])))
