
double __cdecl __extendsfdf2(float param_1)

{
  float fVar1;
  ulonglong uVar2;
  uint uVar3;
  ulonglong uVar4;
  undefined1 in_register_00001204 [12];
  undefined1 auVar5 [16];
  
  auVar5._4_12_ = in_register_00001204;
  auVar5._0_4_ = param_1;
  fVar1 = ABS(param_1);
  if ((int)fVar1 - 0x800000U < 0x7f000000) {
    uVar4 = (ulonglong)(uint)fVar1 * 0x20000000;
    uVar2 = uVar4 + 0x3800000000000000;
  }
  else {
    if ((uint)fVar1 < 0x7f800000) {
      if (fVar1 == 0.0) {
        uVar2 = 0;
        uVar4 = 0xff800000;
        goto LAB_14002755c;
      }
      uVar3 = 0x1f;
      if (fVar1 != 0.0) {
        for (; (uint)fVar1 >> uVar3 == 0; uVar3 = uVar3 - 1) {
        }
      }
      uVar4 = (ulonglong)(uint)fVar1 << ((char)(uVar3 ^ 0x1f) + 0x15U & 0x3f) ^ 0x10000000000000;
      uVar2 = (ulonglong)(0x381 - ((uVar3 ^ 0x1f) + 0x38 & 0x3f)) << 0x34;
    }
    else {
      uVar4 = (ulonglong)(uint)fVar1 << 0x1d;
      uVar2 = 0x7ff0000000000000;
    }
    uVar2 = uVar2 | uVar4;
  }
LAB_14002755c:
  uVar3 = movmskps((int)uVar4,auVar5);
  return (double)((ulonglong)uVar3 << 0x3f | uVar2);
}

