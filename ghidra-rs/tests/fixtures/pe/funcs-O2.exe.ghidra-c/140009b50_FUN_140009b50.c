
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double FUN_140009b50(undefined8 param_1,longlong param_2)

{
  longlong lVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  double dVar5;
  uint uVar6;
  ulonglong uVar7;
  double dVar8;
  undefined1 in_XMM0 [16];
  
  dVar8 = in_XMM0._0_8_;
  if ((!NAN(dVar8)) && ((in_XMM0._4_4_ >> 0x14 & 0x7ff) < 0x7ff)) {
    dVar5 = (double)((ulonglong)dVar8 & 0x8000000000000000);
    uVar7 = (longlong)dVar8 * 2;
    lVar1 = 0x3f;
    if (uVar7 != 0) {
      for (; uVar7 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar4 = ((uint)lVar1 ^ 0xffffffc0) + 0xc;
    if ((ulonglong)ABS(dVar8) >> 0x34 != 0) {
      uVar4 = (uint)(uVar7 >> 0x35);
    }
    iVar3 = (int)param_2;
    if (-1 < iVar3) {
      if ((int)(0x7fe - uVar4) < iVar3) {
        return (double)((ulonglong)dVar8 & 0x8000000000000000 | (ulonglong)DAT_14002a740);
      }
      uVar6 = uVar4 + iVar3;
      if (uVar6 == 0 || SCARRY4(uVar4,iVar3) != (int)uVar6 < 0) {
        return (double)((longlong)dVar8 << ((byte)param_2 & 0x3f) | (ulonglong)dVar5);
      }
      if ((int)uVar4 < 1) {
        return (double)((longlong)dVar8 << (1U - (char)uVar4 & 0x3f) & 0xfffffffffffffU |
                        (ulonglong)uVar6 << 0x34 | (ulonglong)dVar5);
      }
      return (double)((param_2 << 0x34) + (longlong)dVar8);
    }
    uVar6 = -iVar3;
    if ((int)-uVar4 < iVar3) {
      return (double)((longlong)dVar8 - ((ulonglong)uVar6 << 0x34));
    }
    if (iVar3 < (int)(-0x34 - uVar4)) {
      return dVar5;
    }
    uVar2 = 1 - (iVar3 + uVar4);
    if ((int)uVar6 < (int)uVar2) {
      uVar2 = uVar6;
    }
    uVar6 = 0;
    for (dVar5 = dVar8; ((ulonglong)dVar5 & 1) == 0;
        dVar5 = (double)((ulonglong)dVar5 >> 1 | 0x8000000000000000)) {
      uVar6 = uVar6 + 1;
    }
    uVar2 = uVar2 - 1 & 0x3f;
    uVar7 = 0;
    if (0 < (int)uVar4) {
      uVar7 = 0x10000000000000;
    }
    dVar8 = (double)((ulonglong)dVar8 & (ulonglong)DAT_14002a730 |
                    ~(ulonglong)(uVar6 == uVar2) &
                    ((uVar7 | (ulonglong)dVar8 & 0xfffffffffffff) >> (sbyte)uVar2) + 1 >> 1 &
                    (ulonglong)DAT_14002a720);
  }
  return dVar8;
}

