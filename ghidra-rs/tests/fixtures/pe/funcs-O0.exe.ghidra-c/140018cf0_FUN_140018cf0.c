
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140018cf0(ulonglong param_1,int param_2)

{
  ushort uVar1;
  short sVar2;
  ushort uVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  undefined1 extraout_var [12];
  undefined1 auVar8 [16];
  
  auVar8._0_4_ = (float)FUN_1400265a0();
  auVar8._4_12_ = extraout_var;
  if (NAN(auVar8._0_4_)) {
    return param_1;
  }
  uVar3 = (ushort)param_1;
  if (0x7bff < (uVar3 & 0x7fff)) {
    return param_1;
  }
  uVar4 = uVar3 & 0x8000;
  uVar6 = uVar3 >> 10 & 0x1f;
  if ((uVar3 >> 10 & 0x1f) == 0) {
    uVar1 = 0xf;
    if ((ushort)(uVar3 * 2) != 0) {
      for (; (ushort)(uVar3 * 2) >> uVar1 == 0; uVar1 = uVar1 - 1) {
      }
    }
    uVar6 = 5 - (uVar1 ^ 0xf);
  }
  if (param_2 < 0) {
    if ((int)-uVar6 < param_2) {
LAB_140018e2c:
      return param_1 & 0xffffffffffff0000 | (ulonglong)(ushort)(uVar3 + (short)param_2 * 0x400);
    }
    if ((int)(-10 - uVar6) <= param_2) {
      iVar7 = 1 - (param_2 + uVar6);
      if (-param_2 < iVar7) {
        iVar7 = -param_2;
      }
      sVar2 = 0;
      for (uVar5 = uVar3 | 0x10000; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        sVar2 = sVar2 + 1;
      }
      uVar5 = iVar7 - 1U & 0xf;
      return param_1 & (ulonglong)DAT_14002c7f0 |
             (auVar8._0_8_ & 0xffffffffffff0000 |
             (ulonglong)
             (ushort)(~(ushort)(sVar2 == (short)uVar5) &
                     (ushort)(((((uint)(0 < (int)uVar6) << 10 | uVar3 & 0x3ff) >> (sbyte)uVar5) + 1
                              & 0xffff) >> 1))) & (ulonglong)DAT_14002c7e0;
    }
  }
  else {
    if ((int)(0x1e - uVar6) < param_2) {
      return auVar8._0_8_ & 0xffffffffffff0000 | 0x7c00 | param_1 & (ulonglong)DAT_14002c7f0;
    }
    iVar7 = uVar6 + param_2;
    if (iVar7 == 0 || SCARRY4(uVar6,param_2) != iVar7 < 0) {
      uVar3 = uVar3 << ((byte)param_2 & 0x1f);
    }
    else {
      if (0 < (int)uVar6) goto LAB_140018e2c;
      uVar3 = uVar3 << (1U - (char)uVar6 & 0x1f) & 0x3ff | (short)iVar7 * 0x400;
    }
    uVar4 = uVar4 | uVar3;
  }
  return param_1 & 0xffffffffffff0000 | (ulonglong)uVar4;
}

