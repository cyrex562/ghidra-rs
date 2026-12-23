
ulonglong FUN_14001c740(byte *param_1,ulonglong *param_2)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  if ((*param_1 != 0x30) || ((param_1[1] | 0x20) != 0x78)) {
    uVar3 = FUN_1400d1d60((longlong)param_1);
    uVar4 = FUN_1400341c0(param_1,(longlong *)param_2,uVar3 & 0x3fffffff,1);
    return uVar4;
  }
  uVar4 = 1;
  do {
    lVar1 = uVar4 + 1;
    uVar4 = uVar4 + 1;
  } while (param_1[lVar1] == 0x30);
  iVar2 = (int)uVar4;
  uVar7 = (ulonglong)param_1[uVar4 & 0xffffffff];
  if (((&DAT_1400fd560)[uVar7] & 8) == 0) {
    uVar6 = 0;
    uVar4 = uVar4 & 0xffffffff;
    iVar5 = iVar2;
  }
  else {
    uVar6 = 0;
    do {
      uVar6 = (ulonglong)(((char)((char)uVar7 * '\x02') >> 7 & 9U) + (char)uVar7 & 0xf) | uVar6 << 4
      ;
      uVar7 = (ulonglong)param_1[uVar4 + 1];
      uVar4 = uVar4 + 1;
    } while (((&DAT_1400fd560)[uVar7] & 8) != 0);
    iVar5 = (int)uVar4;
  }
  *param_2 = uVar6;
  return (ulonglong)((uint)(0x10 < iVar5 - iVar2 || param_1[uVar4] != 0) * 2);
}

