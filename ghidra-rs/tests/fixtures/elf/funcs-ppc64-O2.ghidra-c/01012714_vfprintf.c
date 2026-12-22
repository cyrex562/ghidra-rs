
wchar_t vfprintf(FILE *f,char *fmt,va_list ap)

{
  bool bVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  wchar_t wVar5;
  long in_r12;
  uchar *puVar6;
  wchar_t wVar7;
  byte unaff_cr2;
  uchar auStack_110 [8];
  long lStack_108;
  undefined1 auStack_c0 [80];
  undefined1 auStack_70 [16];
  undefined1 auStack_60 [16];
  undefined8 uStack_50;
  va_list pcStack_40;
  va_list pcStack_38;
  
                    /* Unresolved local var: va_list ap2@[???]
                       Unresolved local var: wchar_t[10] nl_type@[???]
                       Unresolved local var: arg[10] nl_arg@[???]
                       Unresolved local var: uchar[80] internal_buf@[???]
                       Unresolved local var: uchar * saved_buf@[???]
                       Unresolved local var: wchar_t __need_unlock@[???]
                       Unresolved local var: wchar_t olderr@[???]
                       Unresolved local var: wchar_t ret@[???] */
  lVar3 = in_r12 + 0x1b19c;
  auStack_60 = (undefined1  [16])0x0;
  uStack_50 = 0;
  auStack_70 = (undefined1  [16])0x0;
  pcStack_40 = ap;
  pcStack_38 = ap;
  iVar4 = FUN_0101290c(0,fmt,&pcStack_40,auStack_c0);
  if (iVar4 < 0) {
    return L'\xffffffff';
  }
  if (f->lock < 0) {
    bVar1 = (unaff_cr2 >> 1 & 1) == (unaff_cr2 >> 1 & 1);
  }
  else {
    lStack_108 = lVar3;
    iVar4 = __lockfile(f);
    bVar1 = iVar4 == 0;
  }
  uVar2 = f->flags;
  f->flags = uVar2 & 0xffffffdf;
  if (f->buf_size == 0) {
    puVar6 = f->buf;
    f->buf = auStack_110;
    f->buf_size = 0x50;
    f->wend = (uchar *)0x0;
    f->wpos = (uchar *)0x0;
    f->wbase = (uchar *)0x0;
LAB_01012810:
    lStack_108 = lVar3;
    iVar4 = __towrite(f);
    wVar5 = L'\xffffffff';
    if (iVar4 != 0) goto LAB_01012844;
  }
  else {
    puVar6 = (uchar *)0x0;
    if (f->wend == (uchar *)0x0) goto LAB_01012810;
  }
  lStack_108 = lVar3;
  wVar5 = FUN_0101290c(f,fmt,&pcStack_40,auStack_c0,auStack_70);
LAB_01012844:
  if (puVar6 != (uchar *)0x0) {
    lStack_108 = lVar3;
    (*f->write)(f,(uchar *)0x0,0);
    f->buf = puVar6;
    f->buf_size = 0;
    f->wbase = (uchar *)0x0;
    if (f->wpos == (uchar *)0x0) {
      wVar5 = L'\xffffffff';
    }
    f->wend = (uchar *)0x0;
    f->wpos = (uchar *)0x0;
  }
  wVar7 = L'\xffffffff';
  if ((f->flags & 0x20) == 0) {
    wVar7 = wVar5;
  }
  f->flags = f->flags | uVar2 & 0x20;
  if (!bVar1) {
    lStack_108 = lVar3;
    __unlockfile(f);
  }
  return wVar7;
}

