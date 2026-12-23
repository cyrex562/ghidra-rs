
float __cdecl sqrtf(float param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  if (0x80ffffff < (int)param_1 + 0x80800000U) {
LAB_140019fb4:
    uVar3 = (int)param_1 << 8 | 0x80000000;
    if (((uint)param_1 & 0x800000) != 0) {
      uVar3 = ((uint)param_1 & 0xffffff) << 7;
    }
    lVar5 = (ulonglong)*(ushort *)(&DAT_14005a5d8 + ((uint)param_1 >> 0x10 & 0xfe)) * 0x10000;
    uVar6 = (ulonglong)uVar3 * lVar5 >> 0x20;
    uVar7 = (ulonglong)(0xc0000000 - (int)(uVar6 * lVar5 >> 0x20));
    uVar6 = (ulonglong)((uint)(uVar6 * uVar7 >> 0x1f) & 0xfffffffe);
    uVar2 = (int)((0xc0000000 - (int)(((uint)(lVar5 * uVar7 >> 0x1f) & 0xfffffffe) * uVar6 >> 0x20))
                  * uVar6 >> 0x20) - 1U >> 6;
    uVar4 = uVar2 * uVar2 + uVar3 * -0x10000 + uVar2;
    uVar3 = uVar2 + uVar4 + 1;
    if (uVar3 == 0) {
      uVar1 = 0;
    }
    else {
      uVar1 = 0x1000000;
    }
    return (float)(uVar2 - ((int)uVar4 >> 0x1f) & 0x7fffff |
                  ((uint)param_1 >> 1) + 0x1fc00000 & 0x7f800000) +
           (float)((uVar3 ^ uVar4) & 0x80000000 | uVar1);
  }
  if (param_1 != INFINITY && param_1 != 0.0) {
    if ((uint)param_1 < 0x7f800001) {
      param_1 = (float)((int)(param_1 * 8388608.0) + 0xf4800000);
      goto LAB_140019fb4;
    }
    param_1 = (param_1 - param_1) / 0.0;
  }
  return param_1;
}

