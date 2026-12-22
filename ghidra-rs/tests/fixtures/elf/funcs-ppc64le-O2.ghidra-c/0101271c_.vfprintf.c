
wchar_t _vfprintf(FILE *f,char *fmt,va_list ap)

{
  bool bVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  wchar_t wVar4;
  int iVar5;
  uchar *puVar6;
  wchar_t wVar7;
  byte unaff_cr2;
  undefined8 in_vs1;
  undefined8 in_f1;
  uchar auStack_110 [8];
  undefined **ppuStack_108;
  arg aaStack_c0 [10];
  int local_70 [8];
  undefined8 uStack_50;
  va_list local_40;
  va_list local_38;
  
                    /* local function entry for global function vfprintf at {@address 01012714} */
  auVar3._8_8_ = in_f1;
  auVar3._0_8_ = in_vs1;
  xxpermdiOp((undefined1  [16])0x0,(undefined1  [16])0x0,auVar3);
  uStack_50 = 0;
  local_40 = ap;
  local_38 = ap;
  wVar4 = _printf_core((FILE *)0x0,fmt,&local_40,aaStack_c0,local_70);
  ppuStack_108 = &TOC_BASE;
  if (wVar4 < L'\0') {
    return L'\xffffffff';
  }
  if (f->lock < 0) {
    bVar1 = (unaff_cr2 >> 1 & 1) == (unaff_cr2 >> 1 & 1);
  }
  else {
    iVar5 = __lockfile(f);
    bVar1 = iVar5 == 0;
  }
  ppuStack_108 = &TOC_BASE;
  uVar2 = f->flags;
  f->flags = uVar2 & 0xffffffdf;
  if (f->buf_size == 0) {
    puVar6 = f->buf;
    f->buf = auStack_110;
    f->buf_size = 0x50;
    f->wend = (uchar *)0x0;
    f->wpos = (uchar *)0x0;
    f->wbase = (uchar *)0x0;
LAB_01012814:
    iVar5 = __towrite(f);
    wVar4 = L'\xffffffff';
    if (iVar5 != 0) goto LAB_01012848;
  }
  else {
    puVar6 = (uchar *)0x0;
    if (f->wend == (uchar *)0x0) goto LAB_01012814;
  }
  ppuStack_108 = &TOC_BASE;
  wVar4 = _printf_core(f,fmt,&local_40,aaStack_c0,local_70);
LAB_01012848:
  ppuStack_108 = &TOC_BASE;
  if (puVar6 != (uchar *)0x0) {
    (*f->write)(f,(uchar *)0x0,0);
    f->buf = puVar6;
    f->buf_size = 0;
    f->wbase = (uchar *)0x0;
    if (f->wpos == (uchar *)0x0) {
      wVar4 = L'\xffffffff';
    }
    f->wend = (uchar *)0x0;
    f->wpos = (uchar *)0x0;
  }
  ppuStack_108 = &TOC_BASE;
  wVar7 = L'\xffffffff';
  if ((f->flags & 0x20) == 0) {
    wVar7 = wVar4;
  }
  f->flags = f->flags | uVar2 & 0x20;
  if (!bVar1) {
    __unlockfile(f);
  }
  return wVar7;
}

