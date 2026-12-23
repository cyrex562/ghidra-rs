
undefined1  [16] FUN_18001551c(undefined1 param_1 [16],uint param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  undefined1 auVar4 [16];
  uint uVar5;
  uint uVar6;
  float fVar7;
  
  fVar7 = param_1._0_4_;
  if ((NAN(fVar7)) || (0xfe < ((uint)fVar7 >> 0x17 & 0xff))) {
    return param_1;
  }
  uVar6 = (uint)fVar7 >> 0x17 & 0xff;
  uVar5 = 8 - (int)LZCOUNT((int)fVar7 << 1);
  if (uVar6 != 0) {
    uVar5 = uVar6;
  }
  if ((int)param_2 < 0) {
    if (param_2 + uVar5 != 0 && (int)(param_2 + uVar5) < 0 == SCARRY4(param_2,uVar5)) {
LAB_1800155b8:
      return ZEXT416((int)fVar7 + param_2 * 0x800000);
    }
    if ((int)param_2 < (int)(-0x17 - uVar5)) {
      return ZEXT416((uint)fVar7 & 0x80000000);
    }
    iVar3 = (1 - param_2) - uVar5;
    iVar1 = -param_2;
    if (iVar3 <= (int)-param_2) {
      iVar1 = iVar3;
    }
    uVar6 = ((uint)fVar7 & 0xaaaaaaaa) >> 1 | ((uint)fVar7 & 0x55555555) << 1;
    uVar6 = (uVar6 & 0xcccccccc) >> 2 | (uVar6 & 0x33333333) << 2;
    uVar6 = (uVar6 & 0xf0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f) << 4;
    uVar2 = (uVar6 & 0xff00ff00) >> 8 | (uVar6 & 0xff00ff) << 8;
    uVar6 = 0x800000;
    if ((int)uVar5 < 1) {
      uVar6 = 0;
    }
    uVar5 = ((uVar6 | (uint)fVar7 & 0x7fffff) >> (ulonglong)(iVar1 - 1U & 0x1f)) + 1 >> 1 &
            ((uint)LZCOUNT(uVar2 >> 0x10 | uVar2 << 0x10) == (iVar1 - 1U & 0x1f) ^ 0xffffffff);
  }
  else {
    if ((int)param_2 <= (int)(0xfe - uVar5)) {
      if ((int)(uVar5 + param_2) < 1) {
        uVar5 = (int)fVar7 << (ulonglong)(param_2 & 0x1f);
      }
      else {
        if (0 < (int)uVar5) goto LAB_1800155b8;
        uVar5 = (int)fVar7 << (ulonglong)(1 - uVar5 & 0x1f) & 0x7fffffU |
                (uVar5 + param_2) * 0x800000;
      }
      return ZEXT416(uVar5 | (uint)fVar7 & 0x80000000);
    }
    uVar5 = 0x7f800000;
  }
  auVar4._8_4_ = 0x7fffffff;
  auVar4._0_8_ = 0x7fffffff7fffffff;
  auVar4._12_4_ = 0x7fffffff;
  return param_1 ^ (param_1 ^ ZEXT416(uVar5)) & auVar4;
}

