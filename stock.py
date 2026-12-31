"""Rebuild the aligned x64 image from the supported stock Creative driver."""
import collections
import hashlib
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_CALL
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

STOCK_HASH = "ded4b48d46a5d1243463318fb4dee1836f5bc08f34139239c92edd656d4b2c73"
ALIGNED_HASH = "c54e298f71a98bb03515bb6cb024117fd450fc4bbec388b22230834a32240188"


def recover_tables(pe):
    base=pe.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    unwind=[];indexed=[]
    for f in pe.DIRECTORY_ENTRY_EXCEPTION:
        start=f.struct.BeginAddress;end=f.struct.EndAddress;u=f.struct.UnwindData
        raw=pe.get_data(u,4);flags=raw[0]>>3;count=raw[2]
        tail=u+4+((count+1)&~1)*2
        rec=dict(begin=hex(start),end=hex(end),unwind=hex(u),version=raw[0]&7,flags=flags,codes=count,tail=hex(tail))
        if flags&3:
            handler=struct.unpack('<I',pe.get_data(tail,4))[0]
            rec['handler']=hex(handler)
            rec['language_data_hex']=pe.get_data(tail+4,64).hex()
            if handler==0xecc4:
                n=struct.unpack('<I',pe.get_data(tail+4,4))[0]
                assert n<100
                rows=[]
                for i in range(n):
                    vals=struct.unpack('<IIII',pe.get_data(tail+8+16*i,16))
                    rows.append(dict(zip(['begin','end','handler','jump'],[hex(x) for x in vals])))
                rec['scope_count']=n;rec['scopes']=rows
        unwind.append(rec)
        arr=list(md.disasm(pe.get_data(start,end-start),base+start))
        for ins in arr:
            for op in ins.operands:
                if op.type==X86_OP_MEM:
                    if op.mem.index and op.mem.scale in [4,8] and 0x380<=op.mem.disp<pe.OPTIONAL_HEADER.SizeOfImage:
                        indexed.append(dict(rva=hex(ins.address-base), table_candidate=hex(op.mem.disp)))
    return dict(unwind=unwind,relative_switch_candidates=indexed)


def recover_code(pe, tables):
    base=pe.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    def executable(rva):
        s=pe.get_section_by_rva(rva)
        return s is not None and bool(s.Characteristics & 0x20000000) and rva<s.VirtualAddress+s.Misc_VirtualSize
    functions=[(f.struct.BeginAddress,f.struct.EndAddress) for f in pe.DIRECTORY_ENTRY_EXCEPTION]
    starts={a for a,b in functions}
    seeds=set(starts)|{pe.OPTIONAL_HEADER.AddressOfEntryPoint}
    for u in tables['unwind']:
        if 'handler' in u:seeds.add(int(u['handler'],16))
        for scope in u.get('scopes',[]):
            if int(scope['handler'],16)>1:seeds.add(int(scope['handler'],16))
            if int(scope['jump'],16):seeds.add(int(scope['jump'],16))
    instructions={};owners={};work=list(seeds);invalid=[];overlaps=[]
    def walk():
        while work:
            rva=work.pop()
            if rva in instructions:continue
            if rva in owners:
                overlaps.append(dict(rva=hex(rva),owner=hex(owners[rva])));continue
            if not executable(rva):continue
            ins=next(md.disasm(pe.get_data(rva,15),base+rva,count=1),None)
            if ins is None:invalid.append(hex(rva));continue
            if ins.mnemonic in ['int3','ud2']:continue
            instructions[rva]=ins
            for j in range(ins.size):
                if rva+j in owners and owners[rva+j]!=rva:overlaps.append(dict(rva=hex(rva+j),owner=hex(owners[rva+j])))
                owners[rva+j]=rva
            target=None
            if ins.operands and ins.operands[0].type==X86_OP_IMM and (ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)):
                target=ins.operands[0].imm-base
                if executable(target):work.append(target)
            if ins.group(CS_GRP_RET) or ins.mnemonic in ['jmp','iretq','int','hlt']:continue
            work.append(rva+ins.size)
    walk()
    unknown=[]
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in block.entries:
            if e.type!=10:continue
            target=struct.unpack('<Q',pe.get_data(e.rva,8))[0]-base
            if not executable(target):continue
            if target in instructions:continue
            b=pe.get_data(target,40)
            # Executable section may contain UTF-16 strings. Do not seed them.
            utf16=sum(1 for i in range(0,min(32,len(b))-1,2) if 0x20<=b[i]<=0x7e and b[i+1]==0)>=5
            ascii_text=sum(0x20<=x<=0x7e for x in b[:16])>=12
            if not utf16 and not ascii_text:
                work.append(target)
            else:unknown.append(dict(source=hex(e.rva),target=hex(target),classification='string-like data',bytes=b.hex()))
    walk()
    def literal_string(b):
        # NUL-terminated printable strings, including one-character UTF-16 "0".
        end=b.find(b'\0')
        ascii_ok=end>=1 and all(32<=x<127 for x in b[:end])
        wide=[]
        for j in range(0,len(b)-1,2):
            v=b[j]|b[j+1]<<8
            if not v:return ascii_ok or bool(wide)
            if not 32<=v<127:break
            wide.append(v)
        return ascii_ok
    while True:
        extra=set()
        for rva,ins in list(instructions.items()):
            if ins.mnemonic!='lea':continue
            for op in ins.operands:
                if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
                target=rva+ins.size+op.mem.disp
                if not executable(target) or target in instructions:continue
                b=pe.get_data(target,256)
                if not literal_string(b):
                    extra.add(target)
        if not extra:break
        for target in extra:
            assert target not in owners
            work.append(target)
        before=len(instructions);walk()
        assert len(instructions)>before
    uncovered=[]
    for a,b in functions:
        missing=[r for r in range(a,b) if r not in owners and pe.get_data(r,1)!=b'\xcc']
        if missing:uncovered.append(dict(begin=hex(a),end=hex(b),uncovered_bytes=len(missing),first=hex(missing[0]),bytes=pe.get_data(missing[0],40).hex()))
    if invalid or overlaps or uncovered or unknown:
        raise ValueError("Incomplete instruction recovery")
    return instructions


def align(n, a):
    return (n + a - 1) & ~(a - 1)


def relayout(original):
    pe = pefile.PE(data=original)
    base = pe.OPTIONAL_HEADER.ImageBase
    tables = recover_tables(pe)
    instructions = recover_code(pe, tables)
    assert pe.FILE_HEADER.Machine == 0x8664
    assert pe.OPTIONAL_HEADER.SectionAlignment == 128
    assert pe.OPTIONAL_HEADER.FileAlignment == 128
    assert {i for i, d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY) if d.Size} == {1, 2, 3, 4, 5, 6, 12}

    sections = []
    new_va = 4096
    for s in pe.sections:
        name = s.Name.rstrip(b'\0').decode()
        rec = dict(name=name, old_rva=s.VirtualAddress,
                   old_virtual=s.Misc_VirtualSize, old_raw=s.SizeOfRawData,
                   old_span=max(s.Misc_VirtualSize, s.SizeOfRawData),
                   new_rva=new_va, new_virtual=s.Misc_VirtualSize,
                   characteristics=s.Characteristics)
        sections.append(rec)
        new_va = align(new_va + align(rec['old_span'], 512), 4096)

    def mapping(rva):
        if 0 <= rva < pe.OPTIONAL_HEADER.SizeOfHeaders: return rva
        for s in sections:
            if s['old_rva'] <= rva < s['old_rva'] + s['old_span']:
                return s['new_rva'] + rva - s['old_rva']
        raise ValueError(f'unclassified RVA {rva:#x}')

    # A new relocation table is appended to .reloc. Preserve its old contents so
    # that an unrelated pointer into the original section would not be destroyed.
    fixups = []
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in block.entries:
            if not e.type: continue
            assert e.type == 10
            old_value = struct.unpack('<Q', pe.get_data(e.rva, 8))[0]
            fixups.append(dict(old_site=e.rva, new_site=mapping(e.rva),
                               old_target=old_value-base, new_target=mapping(old_value-base)))
    assert len(fixups) == 602
    pages = collections.defaultdict(list)
    for f in fixups:
        pages[f['new_site'] & ~4095].append(0xa000 | (f['new_site'] & 4095))
    reloc_bytes = bytearray()
    for page, entries in sorted(pages.items()):
        entries.sort()
        if len(entries) % 2: entries.append(0)
        reloc_bytes += struct.pack('<II', page, 8 + 2*len(entries))
        reloc_bytes += struct.pack('<' + 'H'*len(entries), *entries)
    reloc_section = next(s for s in sections if s['name'] == '.reloc')
    reloc_tail = align(reloc_section['old_span'], 16)
    reloc_section['new_virtual'] = reloc_tail + len(reloc_bytes)
    reloc_rva = reloc_section['new_rva'] + reloc_tail
    text = sections[0]
    assert text['name'] == '.text'
    shim_old_rva = text['old_rva'] + text['old_virtual']
    shim_rva = mapping(shim_old_rva)
    text['new_virtual'] += 17
    assert pe.get_data(shim_old_rva, 17) == bytes(17)
    for s in sections:
        if s['name'] == 'INIT': s['characteristics'] &= ~0x80000000
        s['new_raw_size'] = align(max(s['old_raw'], s['new_virtual']), 512)
        assert s['new_raw_size'] <= align(s['old_span'], 4096)
    size_of_image = align(sections[-1]['new_rva'] + sections[-1]['new_raw_size'], 4096)
    size_of_headers = align(pe.OPTIONAL_HEADER.SizeOfHeaders, 512)
    file_cursor = size_of_headers
    for s in sections:
        s['new_raw_pointer'] = file_cursor
        file_cursor += s['new_raw_size']
    output = bytearray(file_cursor)
    output[:pe.OPTIONAL_HEADER.SizeOfHeaders] = original[:pe.OPTIONAL_HEADER.SizeOfHeaders]
    for old, s in zip(pe.sections, sections):
        output[s['new_raw_pointer']:s['new_raw_pointer'] + old.SizeOfRawData] = original[old.PointerToRawData:old.PointerToRawData + old.SizeOfRawData]

    def offset_new(rva):
        if 0 <= rva < size_of_headers: return rva
        for s in sections:
            if s['new_rva'] <= rva < s['new_rva'] + s['new_raw_size']:
                return s['new_raw_pointer'] + rva - s['new_rva']
        raise ValueError(f'new RVA has no file bytes: {rva:#x}')

    touched = {}
    def write_at_new(rva, data, kind):
        off = offset_new(rva)
        old = bytes(output[off:off+len(data)])
        if old == data: return
        for p in range(off, off+len(data)):
            assert p not in touched, (kind, hex(rva), touched.get(p))
            touched[p] = kind
        output[off:off+len(data)] = data
    def write_old(rva, data, kind): write_at_new(mapping(rva), data, kind)
    def write32_old(rva, value, kind): write_old(rva, struct.pack('<I', value), kind)
    def patch_header(structure, field, value, fmt='<I'):
        off = structure.get_field_absolute_offset(field)
        struct.pack_into(fmt, output, off, value)

    # Header fields and section table are file offsets, not mapped image addresses.
    opt = pe.OPTIONAL_HEADER
    for field, val in dict(AddressOfEntryPoint=mapping(opt.AddressOfEntryPoint),
            BaseOfCode=mapping(opt.BaseOfCode), SectionAlignment=4096,
            FileAlignment=512, SizeOfImage=size_of_image, SizeOfHeaders=size_of_headers,
            SizeOfCode=sum(s['new_raw_size'] for s in sections if s['characteristics'] & 0x20),
            SizeOfInitializedData=sum(s['new_raw_size'] for s in sections if s['characteristics'] & 0x40),
            CheckSum=0).items(): patch_header(opt, field, val)
    patch_header(opt, 'DllCharacteristics', opt.DllCharacteristics | 0x100, '<H')
    for old, s in zip(pe.sections, sections):
        for field, val in dict(Misc_VirtualSize=s['new_virtual'], VirtualAddress=s['new_rva'],
                SizeOfRawData=s['new_raw_size'], PointerToRawData=s['new_raw_pointer'],
                Characteristics=s['characteristics']).items(): patch_header(old, field, val)
    for i, d in enumerate(opt.DATA_DIRECTORY):
        va, size = d.VirtualAddress, d.Size
        if i == 4: va, size = 0, 0
        elif i == 5: va, size = reloc_rva, len(reloc_bytes)
        elif va: va = mapping(va)
        struct.pack_into('<II', output, d.get_file_offset(), va, size)

    iat = next(entry.address - base for dll in pe.DIRECTORY_ENTRY_IMPORT
               for entry in dll.imports if entry.name == b"ExAllocatePoolWithTag")
    calls = {rva for rva, ins in instructions.items()
             if ins.bytes[:2] == b"\xff\x15" and rva + ins.size + ins.operands[0].mem.disp == iat}
    assert len(calls) == 108
    indexed_fields = {int(c['rva'], 16): int(c['table_candidate'], 16) for c in tables['relative_switch_candidates']}
    assert len(indexed_fields) == 4
    for rva, ins in sorted(instructions.items()):
        if rva in calls:
            assert ins.bytes[:2] == b'\xff\x15' and ins.size == 6
            assert rva + 6 + ins.operands[0].mem.disp == iat
            write_old(rva, b'\xe8' + struct.pack('<i', shim_rva - (mapping(rva)+5)) + b'\x90', 'nx-pool-call')
            continue
        for operand in ins.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                target = rva + ins.size + operand.mem.disp
                disp = mapping(target) - (mapping(rva) + ins.size)
                # Capstone 5 reports disp_size=2 for some 66-prefixed SSE RIP
                # operands despite the encoded displacement being disp32.
                assert struct.unpack('<i', ins.bytes[ins.disp_offset:ins.disp_offset+4])[0] == operand.mem.disp
                write_old(rva+ins.disp_offset, struct.pack('<i', disp), 'rip-relative')


            elif operand.type == X86_OP_IMM and (ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)):
                target = operand.imm - base
                disp = mapping(target) - (mapping(rva) + ins.size)
                assert ins.imm_size in [1, 4]
                assert -(1 << (8*ins.imm_size-1)) <= disp < (1 << (8*ins.imm_size-1))
                data = disp.to_bytes(ins.imm_size, 'little', signed=True)
                write_old(rva+ins.imm_offset, data, 'relative-control-transfer')


        if rva in indexed_fields:
            assert any(op.type == X86_OP_MEM and op.mem.index and op.mem.disp == indexed_fields[rva] for op in ins.operands)
            assert struct.unpack('<i', ins.bytes[ins.disp_offset:ins.disp_offset+4])[0] == indexed_fields[rva]
            write_old(rva+ins.disp_offset, struct.pack('<I', mapping(indexed_fields[rva])), 'image-relative-coefficient-table')


    # Leaf tail-jump shim preserves the original caller's stack and parameters.
    shim = bytes.fromhex('f6 c1 01 75 06 81 c9 00 02 00 00 ff 25') + struct.pack('<i', mapping(iat) - (shim_rva+17))
    write_at_new(shim_rva, shim, 'nx-pool-shim')
    for f in fixups:
        write_old(f['old_site'], struct.pack('<Q', base+f['new_target']), 'absolute-dir64-pointer')
    write_at_new(reloc_rva, bytes(reloc_bytes), 'new-base-relocation-table')

    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        desc = imp.struct
        for field in ['OriginalFirstThunk', 'Name', 'FirstThunk']:
            old_rva = pe.get_rva_from_offset(desc.get_field_absolute_offset(field))
            write32_old(old_rva, mapping(getattr(desc, field)), 'import-descriptor-rva')
        for thunk in set([desc.OriginalFirstThunk, desc.FirstThunk]):
            index = 0
            while True:
                value = struct.unpack('<Q', pe.get_data(thunk+8*index, 8))[0]
                if not value: break
                if not value & (1 << 63):
                    write_old(thunk+8*index, struct.pack('<Q', mapping(value)), 'import-thunk-rva')
                index += 1


    for f in pe.DIRECTORY_ENTRY_EXCEPTION:
        for field in ['BeginAddress', 'EndAddress', 'UnwindData']:
            pos = pe.get_rva_from_offset(f.struct.get_field_absolute_offset(field))
            write32_old(pos, mapping(getattr(f.struct, field)), 'runtime-function-rva')
    seen = set()
    for u in tables['unwind']:
        unwind = int(u['unwind'], 16)
        if unwind in seen: continue
        seen.add(unwind)
        assert u['version'] == 1 and not u['flags'] & 4
        if 'handler' not in u: continue
        tail = int(u['tail'], 16)
        write32_old(tail, mapping(int(u['handler'], 16)), 'unwind-handler-rva')
        if u['flags'] == 3:
            # Handler D87C delegates to D810 using HandlerData as GS stack-offset
            # data. Preserve those offsets; do not interpret them as image RVAs.
            assert int(u['handler'], 16) == 0xd87c and 'scopes' not in u
        else:
            assert u['flags'] == 1 and int(u['handler'], 16) == 0xecc4
            assert u['scope_count'] == len(u['scopes'])
            for idx, scope in enumerate(u['scopes']):
                for field_idx, field in enumerate(['begin', 'end', 'handler', 'jump']):
                    val = int(scope[field], 16)
                    if val > 1: write32_old(tail+8+16*idx+4*field_idx, mapping(val), 'seh-scope-rva')


    def resources(directory):

        for entry in directory.entries:
            if hasattr(entry, 'directory'): resources(entry.directory)
            elif hasattr(entry, 'data'):
                d = entry.data.struct
                pos = pe.get_rva_from_offset(d.get_field_absolute_offset('OffsetToData'))
                write32_old(pos, mapping(d.OffsetToData), 'resource-data-rva')

    resources(pe.DIRECTORY_ENTRY_RESOURCE)
    for d in pe.DIRECTORY_ENTRY_DEBUG:
        for field, value in [('AddressOfRawData', mapping(d.struct.AddressOfRawData)),
                             ('PointerToRawData', offset_new(mapping(d.struct.AddressOfRawData)))]:
            pos = pe.get_rva_from_offset(d.struct.get_field_absolute_offset(field))
            write32_old(pos, value, 'debug-location')

    new_pe = pefile.PE(data=output)
    patch_header(opt, 'CheckSum', new_pe.generate_checksum())
    return bytes(output)


def prepare_stock(raw: bytes) -> bytes:
    if hashlib.sha256(raw).hexdigest() != STOCK_HASH:
        raise ValueError("Unsupported Creative driver SHA-256")
    if not __debug__:
        raise ValueError("Run without -O so validation checks remain enabled.")
    aligned = relayout(raw)
    if hashlib.sha256(aligned).hexdigest() != ALIGNED_HASH:
        raise ValueError("Unexpected aligned image")
    image = pefile.PE(data=aligned)
    data = bytearray(aligned)
    # Use non-alertable waits at the three mutex acquisition sites.
    for rva in (0x1C482, 0x1C51B, 0x1C5BA):
        offset = image.get_offset_from_rva(rva)
        if data[offset - 2:offset + 1] != b"\x41\xb1\x01":
            raise ValueError(f"Unexpected wait argument at RVA {rva:#x}")
        data[offset] = 0
    return bytes(data)
