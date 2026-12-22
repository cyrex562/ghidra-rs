
size_t __stdio_write(FILE *f,uchar *buf,size_t len)

{
  bool bVar1;
  uchar **ppuVar2;
  uchar *puVar3;
  long lVar4;
  uchar *puVar5;
  uchar *puVar6;
  uchar *puVar7;
  long in_r12;
  int iVar8;
  uchar *puVar9;
  uchar **ppuVar10;
  byte in_xer_so;
  byte in_cr0;
  uchar *puStack_78;
  uchar *apuStack_70 [2];
  size_t sStack_60;
  
                    /* Unresolved local var: iovec[2] iovs@[???]
                       Unresolved local var: size_t rem@[???]
                       Unresolved local var: int iovcnt@[???]
                       Unresolved local var: iovec * iov@[???]
                       Unresolved local var: ssize_t cnt@[???] */
  puVar3 = (uchar *)(in_r12 + 0x1b364);
  puStack_78 = f->wbase;
  apuStack_70[0] = (uchar *)((long)f->wpos - (long)puStack_78);
  puVar9 = (uchar *)((long)apuStack_70[0] + len);
  lVar4 = (long)f->fd;
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    lVar4 = -lVar4;
  }
  apuStack_70[1] = buf;
  sStack_60 = len;
  puVar5 = (uchar *)FUN_010123d8(lVar4,&puStack_78,2);
  puStack_78 = puVar3;
  if (puVar5 != puVar9) {
    iVar8 = 2;
    ppuVar10 = &puStack_78;
    do {
      if ((long)puVar5 < 0) {
        f->wend = (uchar *)0x0;
        f->wpos = (uchar *)0x0;
        f->wbase = (uchar *)0x0;
        f->flags = f->flags | 0x20;
        if (iVar8 == 2) {
          return 0;
        }
        return len - (long)ppuVar10[1];
      }
      puVar6 = ppuVar10[1];
      puVar9 = puVar9 + -(long)puVar5;
      bVar1 = puVar6 < puVar5;
      lVar4 = 0;
      if (bVar1) {
        lVar4 = 0x10;
      }
      puVar7 = (uchar *)0x0;
      if (bVar1) {
        puVar7 = puVar6;
      }
      iVar8 = iVar8 - (uint)(puVar6 < puVar5);
      ppuVar2 = (uchar **)((long)ppuVar10 + lVar4);
      puStack_78 = puVar3;
      *ppuVar2 = *ppuVar2 + ((long)puVar5 - (long)puVar7);
      lVar4 = 8;
      if (bVar1) {
        lVar4 = 0x18;
      }
      *(long *)((long)ppuVar10 + lVar4) =
           *(long *)((long)ppuVar10 + lVar4) - ((long)puVar5 - (long)puVar7);
      lVar4 = (long)f->fd;
      syscall(0);
      if ((bool)(in_xer_so & 1)) {
        lVar4 = -lVar4;
      }
      puVar5 = (uchar *)FUN_010123d8(lVar4,ppuVar2,(long)iVar8);
      puStack_78 = puVar3;
      ppuVar10 = ppuVar2;
    } while (puVar5 != puVar9);
  }
  puVar3 = f->buf;
  f->wbase = puVar3;
  f->wpos = puVar3;
  f->wend = puVar3 + f->buf_size;
  return len;
}

