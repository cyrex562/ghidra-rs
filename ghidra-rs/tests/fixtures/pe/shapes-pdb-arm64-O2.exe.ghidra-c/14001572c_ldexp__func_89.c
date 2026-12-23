
float ldexp__func_89(float param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  
  if ((NAN(param_1)) || (0xfe < ((uint)param_1 >> 0x17 & 0xff))) {
    return param_1;
  }
  uVar5 = (uint)param_1 >> 0x17 & 0xff;
  uVar4 = 8 - (int)LZCOUNT((int)param_1 << 1);
  if (uVar5 != 0) {
    uVar4 = uVar5;
  }
  if (param_2 < 0) {
    if (param_2 + uVar4 != 0 && (int)(param_2 + uVar4) < 0 == SCARRY4(param_2,uVar4)) {
LAB_1400157c8:
      return (float)((int)param_1 + param_2 * 0x800000);
    }
    if (param_2 < (int)(-0x17 - uVar4)) {
      return (float)((uint)param_1 & 0x80000000);
    }
    iVar3 = (1 - param_2) - uVar4;
    iVar1 = -param_2;
    if (iVar3 <= -param_2) {
      iVar1 = iVar3;
    }
    uVar5 = ((uint)param_1 & 0xaaaaaaaa) >> 1 | ((uint)param_1 & 0x55555555) << 1;
    uVar5 = (uVar5 & 0xcccccccc) >> 2 | (uVar5 & 0x33333333) << 2;
    uVar5 = (uVar5 & 0xf0f0f0f0) >> 4 | (uVar5 & 0xf0f0f0f) << 4;
    uVar2 = (uVar5 & 0xff00ff00) >> 8 | (uVar5 & 0xff00ff) << 8;
    uVar5 = 0x800000;
    if ((int)uVar4 < 1) {
      uVar5 = 0;
    }
    uVar4 = ((uVar5 | (uint)param_1 & 0x7fffff) >> (ulonglong)(iVar1 - 1U & 0x1f)) + 1 >> 1 &
            ((uint)LZCOUNT(uVar2 >> 0x10 | uVar2 << 0x10) == (iVar1 - 1U & 0x1f) ^ 0xffffffff);
  }
  else {
    if (param_2 <= (int)(0xfe - uVar4)) {
      if ((int)(uVar4 + param_2) < 1) {
        uVar4 = (int)param_1 << (ulonglong)(param_2 & 0x1f);
      }
      else {
        if (0 < (int)uVar4) goto LAB_1400157c8;
        uVar4 = (int)param_1 << (ulonglong)(1 - uVar4 & 0x1f) & 0x7fffffU |
                (uVar4 + param_2) * 0x800000;
      }
      return (float)(uVar4 | (uint)param_1 & 0x80000000);
    }
    uVar4 = 0x7f800000;
  }
  return (float)((uint)param_1 ^ ((uint)param_1 ^ uVar4) & 0x7fffffff);
}

