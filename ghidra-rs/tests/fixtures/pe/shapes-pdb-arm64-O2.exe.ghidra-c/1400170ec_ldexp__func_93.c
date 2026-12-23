
float2 ldexp__func_93(float2 param_1,int param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  float fVar8;
  undefined1 in_register_00005002 [14];
  undefined1 auVar9 [16];
  float fVar10;
  
  auVar9._2_14_ = in_register_00005002;
  auVar9._0_2_ = param_1;
  fVar10 = (float)param_1;
  uVar7 = auVar9._0_4_;
  if (NAN(fVar10) || 0x1e < (uVar7 >> 10 & 0x1f)) {
    return param_1;
  }
  uVar6 = (uVar7 & 0x7fffffff) >> 10 & 0x1f;
  uVar1 = 5 - ((int)LZCOUNT((uVar7 & 0x7fff) << 1) - 0x10U & 0xffff);
  if (uVar6 != 0) {
    uVar1 = uVar6;
  }
  if (-1 < param_2) {
    if ((int)(0x1e - uVar1) < param_2) {
      return (float2)(float)((uint)fVar10 ^ ((uint)fVar10 ^ 0x7f800000) & 0x7fffffff);
    }
    if ((int)(uVar1 + param_2) < 1) {
      uVar5 = (ushort)(uVar7 << (ulonglong)(param_2 & 0x1f));
    }
    else {
      if (0 < (int)uVar1) goto LAB_1400171a8;
      uVar5 = (ushort)(uVar7 << (ulonglong)(1 - uVar1 & 0x1f)) & 0x3ff |
              (short)(uVar1 + param_2) * 0x400;
    }
    return (float2)(uVar5 | (ushort)param_1 & 0x8000);
  }
  if (param_2 + uVar1 == 0 || (int)(param_2 + uVar1) < 0 != SCARRY4(param_2,uVar1)) {
    if (param_2 < (int)(-10 - uVar1)) {
      return (float2)((ushort)param_1 & 0x8000);
    }
    iVar4 = (1 - param_2) - uVar1;
    iVar2 = -param_2;
    if (iVar4 <= -param_2) {
      iVar2 = iVar4;
    }
    uVar6 = (uVar7 & 0xaaaaaaaa) >> 1 | (uVar7 & 0x55555555 | 0x10000) << 1;
    uVar6 = (uVar6 & 0xcccccccc) >> 2 | (uVar6 & 0x33333333) << 2;
    uVar6 = (uVar6 & 0xf0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f) << 4;
    uVar3 = (uVar6 & 0xff00ff00) >> 8 | (uVar6 & 0xff00ff) << 8;
    uVar6 = 0x400;
    if ((int)uVar1 < 1) {
      uVar6 = 0;
    }
    fVar8 = (float)(float2)((ushort)(((uVar6 | uVar7 & 0x3ff) >> (ulonglong)(iVar2 + 0xfU & 0xf)) +
                                     1 >> 1) &
                           ((uint)LZCOUNT(uVar3 >> 0x10 | uVar3 << 0x10) == (iVar2 + 0xfU & 0xf) ^
                           0xffff));
    return (float2)(float)((uint)fVar8 ^ ((uint)fVar8 ^ (uint)fVar10) & 0x80000000);
  }
LAB_1400171a8:
  return (float2)((short)param_1 + (short)param_2 * 0x400);
}

