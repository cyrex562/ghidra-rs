
long FUN_01012b3c(FILE *param_1,undefined8 param_2,undefined8 param_3)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  uchar *puVar5;
  byte unaff_cr2;
  uchar auStack_110 [8];
  undefined1 *puStack_108;
  undefined1 auStack_c0 [80];
  undefined1 local_70 [16];
  undefined1 auStack_60 [16];
  undefined8 uStack_50;
  undefined8 local_40;
  undefined8 local_38;
  
  auStack_60 = (undefined1  [16])0x0;
  uStack_50 = 0;
  local_70 = (undefined1  [16])0x0;
  local_40 = param_3;
  local_38 = param_3;
  iVar3 = FUN_01012d2c(0,param_2,&local_40,auStack_c0);
  puStack_108 = &_TOC_;
  if (iVar3 < 0) {
    iVar3 = -1;
    goto LAB_01012ce4;
  }
  if (param_1->lock < 0) {
    bVar1 = (unaff_cr2 >> 1 & 1) == (unaff_cr2 >> 1 & 1);
  }
  else {
    iVar3 = __lockfile(param_1);
    bVar1 = iVar3 == 0;
  }
  puStack_108 = &_TOC_;
  uVar2 = param_1->flags;
  param_1->flags = uVar2 & 0xffffffdf;
  if (param_1->buf_size == 0) {
    puVar5 = param_1->buf;
    param_1->buf = auStack_110;
    param_1->buf_size = 0x50;
    param_1->wend = (uchar *)0x0;
    param_1->wpos = (uchar *)0x0;
    param_1->wbase = (uchar *)0x0;
LAB_01012c30:
    iVar3 = __towrite(param_1);
    iVar4 = -1;
    if (iVar3 == 0) goto LAB_01012c48;
  }
  else {
    puVar5 = (uchar *)0x0;
    if (param_1->wend == (uchar *)0x0) goto LAB_01012c30;
LAB_01012c48:
    puStack_108 = &_TOC_;
    iVar4 = FUN_01012d2c(param_1,param_2,&local_40,auStack_c0,local_70);
  }
  puStack_108 = &_TOC_;
  if (puVar5 != (uchar *)0x0) {
    (*param_1->write)(param_1,(uchar *)0x0,0);
    param_1->buf = puVar5;
    param_1->buf_size = 0;
    param_1->wbase = (uchar *)0x0;
    if (param_1->wpos == (uchar *)0x0) {
      iVar4 = -1;
    }
    param_1->wend = (uchar *)0x0;
    param_1->wpos = (uchar *)0x0;
  }
  puStack_108 = &_TOC_;
  iVar3 = -1;
  if ((param_1->flags & 0x20) == 0) {
    iVar3 = iVar4;
  }
  param_1->flags = param_1->flags | uVar2 & 0x20;
  if (!bVar1) {
    __unlockfile(param_1);
  }
LAB_01012ce4:
  return (long)iVar3;
}

