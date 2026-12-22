
size_t ___stdio_write(FILE *f,uchar *buf,size_t len)

{
  bool bVar1;
  undefined ***pppuVar2;
  unsigned_long uVar3;
  undefined **ppuVar4;
  uchar *puVar5;
  undefined **ppuVar6;
  undefined **ppuVar7;
  long lVar8;
  int iVar9;
  undefined **ppuVar10;
  undefined ***pppuVar11;
  byte in_xer_so;
  byte in_cr0;
  undefined **local_78;
  undefined **local_70;
  uchar *local_68;
  size_t local_60;
  
                    /* local function entry for global function __stdio_write at {@address 0101403c}
                        */
  local_78 = (undefined **)f->wbase;
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???] */
  local_70 = (undefined **)((long)f->wpos - (long)local_78);
  ppuVar10 = (undefined **)((long)local_70 + len);
  uVar3 = (unsigned_long)f->fd;
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    uVar3 = -uVar3;
  }
  local_68 = buf;
  local_60 = len;
  ppuVar4 = (undefined **)___syscall_ret(uVar3);
  local_78 = &TOC_BASE;
  if (ppuVar4 != ppuVar10) {
    iVar9 = 2;
    pppuVar11 = &local_78;
    do {
      local_78 = &TOC_BASE;
      if ((long)ppuVar4 < 0) {
        f->wend = (uchar *)0x0;
        f->wpos = (uchar *)0x0;
        f->wbase = (uchar *)0x0;
        f->flags = f->flags | 0x20;
        if (iVar9 == 2) {
          return 0;
        }
        return len - (long)pppuVar11[1];
      }
      ppuVar6 = pppuVar11[1];
      ppuVar10 = (undefined **)((long)ppuVar10 - (long)ppuVar4);
      bVar1 = ppuVar6 < ppuVar4;
      lVar8 = 0;
      if (bVar1) {
        lVar8 = 0x10;
      }
      ppuVar7 = (undefined **)0x0;
      if (bVar1) {
        ppuVar7 = ppuVar6;
      }
      iVar9 = iVar9 - (uint)(ppuVar6 < ppuVar4);
      pppuVar2 = (undefined ***)((long)pppuVar11 + lVar8);
      *pppuVar2 = (undefined **)((long)*pppuVar2 + ((long)ppuVar4 - (long)ppuVar7));
      lVar8 = 8;
      if (bVar1) {
        lVar8 = 0x18;
      }
      *(long *)((long)pppuVar11 + lVar8) =
           *(long *)((long)pppuVar11 + lVar8) - ((long)ppuVar4 - (long)ppuVar7);
      uVar3 = (unsigned_long)f->fd;
      syscall(0);
      if ((bool)(in_xer_so & 1)) {
        uVar3 = -uVar3;
      }
      ppuVar4 = (undefined **)___syscall_ret(uVar3);
      local_78 = &TOC_BASE;
      pppuVar11 = pppuVar2;
    } while (ppuVar4 != ppuVar10);
  }
  puVar5 = f->buf;
  f->wbase = puVar5;
  f->wpos = puVar5;
  f->wend = puVar5 + f->buf_size;
  return len;
}

