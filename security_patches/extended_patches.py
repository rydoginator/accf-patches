#!/usr/bin/env python3
"""USA Rev 0 defensive PowerPC hooks. Emits Gecko C2 codes; requires LLVM clang/objcopy to regenerate."""
from __future__ import annotations
import argparse, hashlib, json, struct, subprocess, tempfile
from pathlib import Path
from generate_patches import Dol, PatchError, generate, gecko_codes

SHA1 = 'c87967b9ac0a943ba04ac16d875f5f79b4c46516'
# A hook executes before the stack frame is opened. Rejects use the original LR;
# accepted input executes the displaced word and Gecko's branch back.
HOOKS = {}

def hook(name, address, original, asm):
    HOOKS[name] = (address, original, asm.strip())

NULL = 'cmplwi 4,0\nbeqlr'
MEMBER = 'cmplwi 3,3\nbgtlr'
hook('direct-item-mask',0x800DE51C,0x9421FFF0, f'''{NULL}
cmplwi 5,32
bnelr''')
hook('sync-buffer',0x800DF388,0x9421FFE0,f'''{NULL}
cmplwi 5,2
bltlr
cmplwi 5,0x3074
bgtlr''')
hook('direct-player-reply',0x800DE7AC,0x9421FFE0,f'''{MEMBER}
{NULL}
cmplwi 5,0x86c9
bltlr
addis 8,4,1
lbz 8,-0x7938(8)
cmplwi 8,1
bgtlr
mulli 8,8,0x54
addi 8,8,0x6c9
ori 8,8,0x8000
cmplw 5,8
bnelr''')
hook('direct-items',0x800DE894,0x9421FFE0,f'''{NULL}
cmplwi 5,1
bltlr
addi 8,5,-1
andi. 9,8,0x1fff
bnelr
srwi 8,8,13
cmplwi 8,11
bgtlr
lbz 8,0(4)
cmplwi 8,1
bgtlr''')
hook('direct-player',0x800DE34C,0x9421FFD0,f'''{MEMBER}
{NULL}
cmplwi 5,0x86ec
bltlr
addis 8,4,1
addi 8,8,-0x7917
lbz 9,-1(8)
cmplwi 9,2
bgtlr
slwi 9,9,13
li 10,0
ori 10,10,0x86e9
subf 10,10,5
cmplw 9,10
bgtlr
subf 10,9,10
cmplwi 10,3
bltlr
add 8,8,9
lbz 9,0(8)
cmplwi 9,1
bgtlr
mulli 9,9,0x3040
addi 10,10,-1
cmplwi 10,2
bltlr
addi 11,10,-2
cmplw 9,11
bgtlr
subf 10,9,10
add 8,8,9
lbz 9,1(8)
cmplwi 9,1
bgtlr
mulli 9,9,0x54
addi 9,9,2
cmplw 9,10
bnelr''')
hook('cockroach-remove',0x800E19E0,0x9421FFE0,f'''{NULL}
cmplwi 5,1
bnelr
lbz 8,0(4)
andi. 9,8,0x30
cmplwi 9,0x30
beqlr
andi. 9,8,0xf
cmplwi 9,3
bgelr''')
# The transfer's three tail-padding bytes hold a 24-bit received count. This
# avoids growing the original object and shifting subsequent global fields.
hook('town-counter-reset',0x800D7F84,0x38800000,'''li 4,0
stb 4,0x43d(3)
sth 4,0x43e(3)''')
hook('direct-town',0x800DE564,0x9421FFC0,f'''cmplwi 3,0
bnelr
{NULL}
cmplwi 5,5
bltlr
lis 8,0x805b
ori 8,8,0x2160
lbz 9,0(8)
cmplwi 9,0
beqlr
# Header is byte-assembled, since network data need not be word aligned.
lbz 9,0(4)
lbz 10,1(4)
slwi 9,9,24
slwi 10,10,16
or 9,9,10
lbz 10,2(4)
slwi 10,10,8
or 9,9,10
lbz 10,3(4)
or 9,9,10
lbz 10,0x525(8)
lhz 11,0x526(8)
slwi 10,10,16
or 10,10,11
cmplw 9,10
bnelr
addi 10,5,-4
cmplwi 9,0
bne 1f
cmplwi 10,0x1635
blelr
b 2f
1:
cmplwi 9,0x1635
bltlr
2:
lis 11,7
ori 11,11,0x4c15
cmplw 9,11
bgelr
subf 11,9,11
cmplw 10,11
bgtlr
add 10,9,10
srwi 11,10,16
stb 11,0x525(8)
sth 10,0x526(8)''')
# Header checks and credit guard. Queue/staging replacement is separate.
hook('receive-header',0x800D4260,0x9421FFE0,f'''{MEMBER}
{NULL}
cmplwi 5,2
bltlr
lis 8,1
ori 8,8,0x6802
cmplw 5,8
bgtlr
lbz 8,0(4)
andi. 9,8,0x10
beq 1f
andi. 9,8,0xf
cmplwi 9,13
bgtlr
bne 2f
cmplwi 5,2
bnelr
b 2f
1:
cmplwi 5,6
bltlr
2:
# mPending is the byte array at g_dNet + 0x61.
lis 9,0x805b
ori 9,9,0x21c1
lbzx 9,9,3
srwi 8,8,5
andi. 8,8,3
cmplw 8,9
bgtlr''')
# Validate complete record and extra streams before accepting a queued packet.
# Minimums are from upstream isNetBlockPayloadValid and original handler copies.
MINIMUMS = {}
for size, ids in {
    1:[0x03,0x04,0x05,0x08,0x2d,0x30,0x51,0x24,0x31,0x32,0x3f,0x58,0x64,0x65,0x66,0x6e,0x71,0x77,0x78,0x0b],
    2:[0x1e,0x1f,0x38,0x3c,0x4e,0x50,0x56,0x57,0x5e,0x6b,0x7c,0x7d,0x7e,0x81],
    3:[0x25,0x26,0x33,0x55,0x5b,0x5c,0x5d,0x69,0x70,0x72,0x73,0x74,0x75,0x76,0x7a,0x7b,0x7f,0x80,0x82],
    4:[0x2b,0x37,0x39,0x3a,0x3b,0x3e,0x4c,0x6a,0x6c,0x6f,0x79,0x40,0x0f,0x2a,0x3d,0x41],
    5:[0x59,0x5a], 8:[0x0c,0x42], 10:[0x6d,0x28], 14:[0x27],
    16:[0x67], 18:[0x29], 24:[0x62], 40:[0x46], 0x19a:[0x2f], 0x200:[0x43,0x44], 0x390:[0x2e],
}.items():
    MINIMUMS.update(dict.fromkeys(ids,size))

# Keep the original LR across the PC-relative minimum-size table lookup.
# Unknown block IDs are rejected rather than handed to the stock dispatcher.
MIN_TABLE = ','.join(str(MINIMUMS.get(i,0)) for i in range(131))
receive_addr,receive_orig,receive_asm=HOOKS['receive-header']
hook('receive-header',receive_addr,receive_orig,receive_asm+f'''
# Direct packets never enter the receive queue.
lbz 8,0(4)
andi. 8,8,0x10
bne .Lreceived
# Setup, queue occupancy, and destination pointer.
lis 8,0x805b
ori 8,8,0x2174
lbz 9,0x14(8)
cmplwi 9,0
beqlr
add 9,8,3
lbz 10,0x1d(9)
cmplwi 10,0
bnelr
slwi 9,3,2
add 9,8,9
lwz 9,4(9)
cmplwi 9,0
beqlr
# Stream and extra sizes are big endian, with no alignment assumption.
lbz 7,2(4)
lbz 8,3(4)
slwi 7,7,8
or 7,7,8
lbz 10,4(4)
lbz 8,5(4)
slwi 10,10,8
or 10,10,8
add 8,7,10
addi 9,5,-6
cmplw 8,9
bnelr
addi 6,4,6
lis 12,0x8047
ori 12,12,0x4620
.Lrecord:
cmplwi 7,0
beq .Lextra
lbz 8,0(6)
cmplwi 8,186
bgelr
slwi 8,8,2
lwzx 8,12,8
addi 7,7,-1
cmplw 8,7
bgtlr
subf 7,8,7
addi 6,6,1
add 6,6,8
b .Lrecord
.Lextra:
mr 7,10
mflr 0
bl .Lminend
.short {MIN_TABLE}
.balign 4
.Lminend:
mflr 12
mtlr 0
.Lblock:
cmplwi 7,0
beq .Lreceived
cmplwi 7,6
bltlr
lbz 10,0(6)
cmplwi 10,131
bgelr
lbz 9,5(6)
srwi 9,9,6
cmplw 9,3
bnelr
lbz 8,1(6)
lbz 9,2(6)
slwi 9,9,8
or 8,8,9
lbz 9,3(6)
andi. 9,9,0xc0
slwi 9,9,10
or 8,8,9
addi 7,7,-6
cmplw 8,7
bgtlr
slwi 11,10,1
lhzx 9,12,11
cmplw 8,9
bltlr
# Play sync has a four-bit record index and message type.
cmplwi 10,0x41
bne .Lnotplay
lbz 9,6(6)
andi. 9,9,0xf
cmplwi 9,8
bgelr
lbz 9,8(6)
srwi 9,9,4
cmplwi 9,4
bgtlr
.Lnotplay:
cmplwi 10,0x58
bne .Lnextblock
cmplwi 8,1
bnelr
lbz 9,6(6)
andi. 11,9,0x30
cmplwi 11,0x30
beqlr
andi. 9,9,0xf
cmplwi 9,3
bgelr
.Lnextblock:
subf 7,8,7
addi 6,6,6
add 6,6,8
b .Lblock
.Lreceived:''')
# Allocate separate manager staging buffers, leaving the original queue slots intact.
STATIC_WRITES = {
    'staging-allocation-hi':(0x800D5648,0x3c800004,0x3c800008),
    'staging-allocation-lo':(0x800D564C,0x38843806,0x3884700c),
    'keep-staging-registered':(0x800D43B4,0x48010f21,0x60000000),
}
hook('staging-base',0x800DC69C,0x3c830001,'''addis 3,3,4
addi 3,3,0x3806''')
hook('staging-heap-size',0x800DCBA0,0x3863fa68,'''addis 3,3,4
addi 3,3,0x3808''')
# The original push holds the receive lock here. The sole stock caller's
# packet pointer and size are saved in this frame at +0x14/+0x18.
hook('queue-copy',0x800D5920,0x7cbdf214,'''cmplwi 30,3
bgt .Lskip
lbz 6,0x14(29)
cmplwi 6,0
beq .Lskip
add 6,29,30
lbz 6,0x1d(6)
cmplwi 6,0
bne .Lskip
slwi 6,30,2
add 6,29,6
lwz 6,4(6)
cmplwi 6,0
beq .Lskip
lwz 7,0x14(1)
lwz 8,0x18(1)
cmplwi 7,0
beq .Lskip
cmplwi 8,6
blt .Lskip
lis 9,1
ori 9,9,0x6802
cmplw 8,9
bgt .Lskip
mtctr 8
.Lcopy:
lbz 9,0(7)
stb 9,0(6)
addi 7,7,1
addi 6,6,1
bdnz .Lcopy
b .Lcopydone
.Lskip:
li 4,0
lis 12,0x800d
ori 12,12,0x5944
mtctr 12
bctr
.Lcopydone:''')
# Replace eager bitwise boolean evaluation with the upstream short-circuit test.
hook('mail-valid-short-circuit',0x80117938,0x88a3038a,'''lbz 5,0x38a(3)
cmplwi 5,32
bgt .Linvalid
lbz 5,0x38d(3)
cmplwi 5,19
bgt .Linvalid
li 3,1
blr
.Linvalid:
li 3,0
blr''')

# Validate lengths of all blocks before the original dispatcher sees any.
hook('block-framing',0x800D3BF8,0x9421FFD0,f'''cmplwi 3,0
beqlr
mr 8,3
mr 9,4
mflr 0
bl .Ldispatchminend
.short {MIN_TABLE}
.balign 4
.Ldispatchminend:
mflr 12
mtlr 0
1:
cmplwi 9,0
beq 2f
cmplwi 9,6
bltlr
lbz 6,0(8)
cmplwi 6,131
bgelr
lbz 10,1(8)
lbz 11,2(8)
slwi 11,11,8
or 10,10,11
lbz 11,3(8)
andi. 11,11,0xc0
slwi 11,11,10
or 10,10,11
addi 9,9,-6
cmplw 10,9
bgtlr
slwi 11,6,1
lhzx 11,12,11
cmplw 10,11
bltlr
cmplwi 6,0x1f
bne 3f
cmplwi 10,0x3074
bgtlr
3:
cmplwi 6,0x41
bne 4f
lbz 11,6(8)
andi. 11,11,0xf
cmplwi 11,8
bgelr
lbz 11,8(8)
srwi 11,11,4
cmplwi 11,4
bgtlr
4:
subf 9,10,9
addi 8,8,6
add 8,8,10
b 1b
2:''')
# Sync-buffer inner entry lengths from the original table (1,46,0x3040).
hook('sync-unpack',0x800DBF34,0x9421FFE0,'''cmplwi 5,0
beqlr
cmplwi 6,0x3072
bgtlr
mr 8,5
mr 9,6
li 10,0
1:
cmplwi 9,0
beq 4f
cmplwi 10,3
bge 4f
lbz 11,0(8)
addi 8,8,1
addi 9,9,-1
cmplwi 11,0
beq 3f
lis 11,0x8047
ori 11,11,0x4c50
slwi 12,10,2
lwzx 11,11,12
cmplw 11,9
bgtlr
subf 9,11,9
add 8,8,11
3:
addi 10,10,1
b 1b
4:''')
# Scene entry readers: bounds-check entire channel before any handler runs.
# r3=this, r4-r6 are arguments; only volatile registers r8-r12 are used.
def scene_read(name,address,limits,capacity,exact=None):
    cases=[]
    for i,limit in enumerate(limits):
        cases += [f'cmplwi 10,{i}',f'bne .Lnext{i}',f'cmplwi 11,{limit}', 'bnelr' if exact==i else 'bgtlr','b 3f',f'.Lnext{i}:']
    hook(name,address,0x9421FFD0,f'''lwz 8,0(3)
lwz 9,4(3)
cmplwi 9,{capacity}
bgtlr
cmplwi 8,0
beqlr
1:
cmplwi 9,4
blt 4f
lbz 10,0(8)
cmplwi 10,{len(limits)}
bgelr
lbz 11,1(8)
lbz 12,2(8)
slwi 11,11,16
slwi 12,12,8
or 11,11,12
lbz 12,3(8)
or 11,11,12
addi 9,9,-4
cmplw 11,9
bgtlr
{chr(10).join(cases)}
blr
3:
subf 9,11,9
addi 8,8,4
add 8,8,11
b 1b
4:''')
scene_read('scene-close',0x800D9BAC,[1,1,1],15)
scene_read('scene-open',0x800D9E74,[1,0,0,0,0],21)
scene_read('scene-leave',0x800DA0F8,[1],5)
scene_read('scene-enter',0x800DA394,[1],5)
scene_read('scene-handover',0x800DA650,[1,1],10,exact=1)
# Block-dispatch payload cap checks at individual handler entries. Addresses
# are resolved from the original handler table, not guessed from function names.
CAPS = {0x11:(0,15),0x13:(0,21),0x16:(0,5),0x18:(0,5),0x1b:(0,10),0x1e:(2,2),0x2f:(0x19a,None),0x30:(1,None)}

def data_at(dol,address,size):
    s=next(s for s in dol.sections if s.contains(address,size))
    off=s.offset+address-s.address
    return dol.data[off:off+size]

def all_hooks(dol):
    result=dict(HOOKS)
    for ident,(lo,hi) in CAPS.items():
        address=struct.unpack('>I',data_at(dol,0x80473e44+4*ident,4))[0]
        original=struct.unpack('>I',dol.text_at(address,4)[1])[0]
        # Notice wrapper is a relative tail branch; it cannot be relocated by C2.
        if original>>26 in (16,18):
            continue
        asm=[]
        if lo: asm.extend([f'cmplwi 5,{lo}','bltlr'])
        if hi is not None: asm.extend([f'cmplwi 5,{hi}','bgtlr'])
        asm.extend(['cmplwi 5,0','beq 1f','cmplwi 4,0','beqlr','1:'])
        result[f'block-payload-{ident:02x}']=(address,original,'\n'.join(asm))
    return result

def assemble(asm,original,clang,objcopy):
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp); src=p/'hook.s'; obj=p/'hook.o'; out=p/'hook.bin'
        src.write_text('.text\n'+asm+f'\n.long 0x{original:08x}\n',encoding='utf-8')
        subprocess.run([clang,'-target','powerpc-unknown-linux-gnu','-c',str(src),'-o',str(obj)],check=True,capture_output=True)
        subprocess.run([objcopy,'-O','binary','-j','.text',str(obj),str(out)],check=True,capture_output=True)
        raw=out.read_bytes()
    # The Gecko handler replaces the final zero word with the return branch.
    if len(raw)%8==0: raw+=struct.pack('>I',0x60000000)
    raw+=b'\0'*4
    return raw

def build(data,clang='clang',objcopy='llvm-objcopy'):
    from resolve_profile import resolve
    profile, manifest = resolve(data)
    dol=Dol(data)
    base=generate(data,None,{'ds-save-second-copy','halloween-shirt-check','notice-add-min-size'})
    pairs=gecko_codes(base); records=[]
    for name,(address,original,replacement) in STATIC_WRITES.items():
        if dol.text_at(address,4)[1]!=struct.pack('>I',original): raise PatchError(f'{name}: original mismatch')
        pairs.extend([(0x20000000|(address-0x80000000),original),(0x04000000|(address-0x80000000),replacement),(0xe0000000,0x80008000)])
        records.append({'id':name,'address':f'0x{address:08X}','original':f'{original:08X}','replacement':f'{replacement:08X}'})
    for entry in manifest['hooks']:
        if 'body' not in entry: continue
        name,address,original,asm=entry['id'],int(entry['address'],16),int(entry['original'],16),entry['assembly']
        if dol.text_at(address,4)[1]!=struct.pack('>I',original): raise PatchError(f'{name}: original mismatch')
        raw=assemble(asm,original,clang,objcopy)
        pairs.extend([(0x20000000|(address-0x80000000),original),(0xc2000000|(address-0x80000000),len(raw)//8)])
        pairs.extend(struct.iter_unpack('>II',raw))
        pairs.append((0xe0000000,0x80008000))
        records.append({'id':name,'address':f'0x{address:08X}','original':f'{original:08X}','body':raw.hex().upper(),'assembly':asm})
    return pairs, records

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--dol',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--clang',default='clang');p.add_argument('--objcopy',default='llvm-objcopy');a=p.parse_args()
    from resolve_profile import identify, description, resolve
    data=a.dol.read_bytes()
    print(description(identify(data)),flush=True)
    profile, manifest=resolve(data)
    pairs,records=build(data,a.clang,a.objcopy)
    a.output.mkdir(parents=True,exist_ok=True)
    (a.output/'RUUE01_extended.gecko.txt').write_text(''.join(f'{x:08X} {y:08X}\n' for x,y in pairs))
    (a.output/'RUUE01.gct').write_bytes(b''.join(struct.pack('>II',x,y) for x,y in [(0x00d0c0de,0x00d0c0de),*pairs,(0xf0000000,0)]))
    from generate_patches import render_riivolution
    (a.output/'legacy.xml').write_text(render_riivolution(generate(data,None,set(manifest['legacy_patches']))))
    manifest['hooks']=records
    (a.output/'extended_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    name=f"ACCF BUGFIXES extended ({profile['label']})"
    (a.output/'RUUE01.ini').write_text(f'[Gecko]\n${name}\n'+''.join(f'{x:08X} {y:08X}\n' for x,y in pairs)+f'[Gecko_Enabled]\n${name}\n')
    print(f'{len(records)-len(STATIC_WRITES)} hooks, {len(STATIC_WRITES)} static edits and 3 retained patches generated')
if __name__=='__main__': main()
