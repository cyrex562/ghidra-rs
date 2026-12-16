
int vfprintf(FILE_conflict *f,char *fmt,__va_list_tag *ap)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  uchar *puVar5;
  uchar auStack_f0 [80];
  arg aaStack_a0 [10];
  u8 auStack_50 [40];
  __va_list_tag local_28 [3];
  
                    /* Unresolved local var: va_list ap2@[???]
                       Unresolved local var: int[10] nl_type@[???]
                       Unresolved local var: arg[10] nl_arg@[???]
                       Unresolved local var: uchar[80] internal_buf@[???]
                       Unresolved local var: uchar * saved_buf@[???]
                       Unresolved local var: int __need_unlock@[???]
                       Unresolved local var: int olderr@[???]
                       Unresolved local var: int ret@[???] */
  fastMemset(auStack_50,0,0x28);
  local_28[0].gpr = ap->gpr;
  local_28[0].fpr = ap->fpr;
  local_28[0].reserved = ap->reserved;
  local_28[0].overflow_arg_area = ap->overflow_arg_area;
  local_28[0].reg_save_area = ap->reg_save_area;
  iVar3 = printf_core((FILE_conflict *)0x0,fmt,(va_list *)local_28,aaStack_a0,(int *)auStack_50);
  if (iVar3 < 0) {
    return -1;
  }
  if (f->lock < 0) {
    bVar2 = true;
  }
  else {
    iVar3 = __lockfile(f);
    bVar2 = iVar3 == 0;
  }
  uVar1 = f->flags;
  f->flags = uVar1 & 0xffffffdf;
  if (f->buf_size == 0) {
    puVar5 = f->buf;
    f->buf = auStack_f0;
    f->buf_size = 0x50;
    f->wend = (uchar *)0x0;
    f->wbase = (uchar *)0x0;
    f->wpos = (uchar *)0x0;
LAB_000321ec:
    iVar3 = __towrite((FILE *)f);
    iVar4 = -1;
    if (iVar3 != 0) goto LAB_0003221c;
  }
  else {
    puVar5 = (uchar *)0x0;
    if (f->wend == (uchar *)0x0) goto LAB_000321ec;
  }
  iVar4 = printf_core(f,fmt,(va_list *)local_28,aaStack_a0,(int *)auStack_50);
LAB_0003221c:
  if (puVar5 != (uchar *)0x0) {
    (*f->write)(f,(uchar *)0x0,0);
    iVar3 = -1;
    if (f->wpos != (uchar *)0x0) {
      iVar3 = iVar4;
    }
    iVar4 = iVar3;
    f->buf = puVar5;
    f->buf_size = 0;
    f->wend = (uchar *)0x0;
    f->wbase = (uchar *)0x0;
    f->wpos = (uchar *)0x0;
  }
  if ((f->flags & 0x20) != 0) {
    iVar4 = -1;
  }
  f->flags = f->flags | uVar1 & 0x20;
  if (!bVar2) {
    __unlockfile(f);
  }
  return iVar4;
}

