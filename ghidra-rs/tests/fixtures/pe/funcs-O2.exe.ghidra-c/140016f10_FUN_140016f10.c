
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140016f10(undefined8 param_1,int param_2)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  float fVar6;
  ulonglong uVar7;
  undefined1 in_XMM0 [16];
  
  uVar7 = in_XMM0._0_8_;
  fVar6 = in_XMM0._0_4_;
  if ((NAN(fVar6)) || (0x7f7fffff < (uint)ABS(fVar6))) {
    return uVar7;
  }
  uVar4 = (uint)fVar6 & 0x80000000;
  uVar3 = 0x1f;
  if ((int)fVar6 * 2 != 0) {
    for (; (uint)((int)fVar6 * 2) >> uVar3 == 0; uVar3 = uVar3 - 1) {
    }
  }
  uVar3 = (uVar3 ^ 0xffffffe0) + 9;
  if ((uint)ABS(fVar6) >> 0x17 != 0) {
    uVar3 = (uint)ABS(fVar6) >> 0x17;
  }
  if (param_2 < 0) {
    if (param_2 <= (int)-uVar3) {
      if (param_2 < (int)(-0x17 - uVar3)) {
        return (ulonglong)uVar4;
      }
      iVar5 = 1 - (param_2 + uVar3);
      if (-param_2 < iVar5) {
        iVar5 = -param_2;
      }
      uVar4 = 0;
      for (fVar1 = fVar6; ((uint)fVar1 & 1) == 0; fVar1 = (float)((uint)fVar1 >> 1 | 0x80000000)) {
        uVar4 = uVar4 + 1;
      }
      uVar2 = iVar5 - 1U & 0x1f;
      return uVar7 & (ulonglong)DAT_14002c470 |
             (ulonglong)
             (~(uint)(uVar4 == uVar2) &
             (((uint)(0 < (int)uVar3) << 0x17 | (uint)fVar6 & 0x7fffff) >> (sbyte)uVar2) + 1 >> 1) &
             (ulonglong)DAT_14002c460;
    }
  }
  else {
    if ((int)(0xfe - uVar3) < param_2) {
      return uVar7 & 0x8000000080000000 | (ulonglong)DAT_14002c480;
    }
    iVar5 = uVar3 + param_2;
    if (iVar5 == 0 || SCARRY4(uVar3,param_2) != iVar5 < 0) {
      return (ulonglong)((int)fVar6 << ((byte)param_2 & 0x1f) | uVar4);
    }
    if ((int)uVar3 < 1) {
      return (ulonglong)
             ((int)fVar6 << (1U - (char)uVar3 & 0x1f) & 0x7fffffU | iVar5 * 0x800000 | uVar4);
    }
  }
  return (ulonglong)(uint)(param_2 * 0x800000 + (int)fVar6);
}

