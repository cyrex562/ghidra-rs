
float sqrtf(float param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  
  if (0x80ffffff < (int)param_1 + 0x80800000U) {
LAB_14000c424:
    lVar4 = (ulonglong)*(ushort *)(&DAT_140026808 + (ulonglong)((uint)param_1 >> 0x11 & 0x7f) * 2) *
            0x10000;
    uVar1 = (int)param_1 << 8 | 0x80000000;
    if (((uint)param_1 & 0x800000) != 0) {
      uVar1 = ((uint)param_1 & 0xffffff) << 7;
    }
    uVar5 = lVar4 * (ulonglong)uVar1 >> 0x20;
    uVar7 = 0xc0000000 - (uVar5 * lVar4 >> 0x20);
    uVar5 = uVar5 * (uVar7 & 0xffffffff) >> 0x1f & 0xfffffffe;
    uVar3 = (uint)((uVar5 * (0xc0000000 -
                             (uVar5 * (lVar4 * (uVar7 & 0xffffffff) >> 0x1f & 0xfffffffe) >> 0x20) &
                            0xffffffff) >> 0x20) + 0xffffffff >> 6) & 0x3ffffff;
    uVar2 = uVar3 * uVar3 + uVar1 * -0x10000 + uVar3;
    uVar1 = uVar3 + uVar2 + 1;
    uVar6 = 0;
    if (uVar1 != 0) {
      uVar6 = 0x1000000;
    }
    return (float)(((uint)param_1 >> 1) + 0x1fc00000 & 0x7f800000 |
                  uVar3 - ((int)uVar2 >> 0x1f) & 0x7fffff) +
           (float)(uVar6 | (uVar1 ^ uVar2) & 0x80000000);
  }
  if ((param_1 != 0.0) && (param_1 != INFINITY)) {
    if ((uint)param_1 < 0x7f800001) {
      param_1 = (float)((int)(param_1 * 8388608.0) + 0xf4800000);
      goto LAB_14000c424;
    }
    param_1 = (param_1 - param_1) / 0.0;
  }
  return param_1;
}

