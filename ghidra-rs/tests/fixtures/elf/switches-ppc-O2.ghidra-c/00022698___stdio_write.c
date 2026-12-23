
size_t __stdio_write(FILE *f,uchar *buf,size_t len)

{
  bool bVar1;
  uchar **ppuVar2;
  unsigned_long uVar3;
  uchar *puVar4;
  uchar *puVar5;
  int iVar6;
  uchar *puVar7;
  int iVar8;
  uchar **ppuVar9;
  byte in_xer_so;
  byte in_cr0;
  uchar *local_2c;
  uchar *local_28 [2];
  size_t local_20;
  
                    /* Unresolved local var: iovec[2] iovs@[???]
                       Unresolved local var: size_t rem@[???]
                       Unresolved local var: int iovcnt@[???]
                       Unresolved local var: iovec * iov@[???]
                       Unresolved local var: ssize_t cnt@[???] */
  local_2c = f->wbase;
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
  ppuVar9 = &local_2c;
  local_28[0] = (uchar *)((int)f->wpos - (int)local_2c);
  puVar7 = (uchar *)((int)local_28[0] + len);
  iVar8 = 2;
  uVar3 = f->fd;
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    uVar3 = -uVar3;
  }
  local_28[1] = buf;
  local_20 = len;
  puVar4 = (uchar *)__syscall_ret(uVar3);
  if (puVar4 != puVar7) {
    do {
      if ((int)puVar4 < 0) {
        f->wend = (uchar *)0x0;
        f->wbase = (uchar *)0x0;
        f->wpos = (uchar *)0x0;
        f->flags = f->flags | 0x20;
        if (iVar8 == 2) {
          return 0;
        }
        return len - (int)ppuVar9[1];
      }
      puVar5 = ppuVar9[1];
      bVar1 = puVar5 < puVar4;
      if (!bVar1) {
        puVar5 = (uchar *)0x0;
      }
      ppuVar2 = ppuVar9 + (uint)bVar1 * 2;
      iVar6 = 0xc;
      *ppuVar2 = *ppuVar2 + ((int)puVar4 - (int)puVar5);
      if (!bVar1) {
        iVar6 = 4;
      }
      iVar8 = iVar8 - (uint)bVar1;
      uVar3 = f->fd;
      *(int *)((int)ppuVar9 + iVar6) = *(int *)((int)ppuVar9 + iVar6) - ((int)puVar4 - (int)puVar5);
      puVar7 = puVar7 + -(int)puVar4;
      syscall(0);
      if ((bool)(in_xer_so & 1)) {
        uVar3 = -uVar3;
      }
      puVar4 = (uchar *)__syscall_ret(uVar3);
      ppuVar9 = ppuVar2;
    } while (puVar4 != puVar7);
  }
  puVar7 = f->buf;
  f->wbase = puVar7;
  f->wpos = puVar7;
  f->wend = puVar7 + f->buf_size;
  return len;
}

