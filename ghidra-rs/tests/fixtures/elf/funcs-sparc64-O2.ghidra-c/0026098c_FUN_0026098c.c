
/* WARNING: Removing unreachable block (ram,0x0026098c) */
/* WARNING: Removing unreachable block (ram,0x00260ba8) */
/* WARNING: Removing unreachable block (ram,0x00260ab0) */
/* WARNING: Removing unreachable block (ram,0x00260be4) */
/* WARNING: Removing unreachable block (ram,0x00260a14) */

undefined ** FUN_0026098c(float param_1)

{
  uint uVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  
  if ((char)(NAN(param_1) * '\x03') == '\x03') {
    return &_GLOBAL_OFFSET_TABLE_;
  }
  fVar4 = ABS(param_1);
  uVar1 = -((int)param_1 >> 0x1f);
  if ((uint)fVar4 < 0x42aeac50) {
    if ((uint)fVar4 < 0x3eb17219) {
      if ((uint)fVar4 < 0x39000001) {
        return (undefined **)&_LCPI220_1;
      }
      iVar2 = 0;
      fVar3 = (float)fzeros();
      fVar4 = param_1;
      goto LAB_00260b30;
    }
    if (0x3f851592 < (uint)fVar4) goto LAB_00260ab8;
    iVar2 = (uVar1 ^ 1) + ((int)param_1 >> 0x1f);
  }
  else {
    if (0x7f800000 < (uint)fVar4) {
      return &_GLOBAL_OFFSET_TABLE_;
    }
    if ((-1 < (int)param_1) && (0x42b17217 < (uint)fVar4)) {
      return (undefined **)&_LCPI220_0;
    }
    if ((0x7fffffff < (uint)param_1) && (0x42cff1b4 < (uint)fVar4)) {
      fzeros();
      return &_GLOBAL_OFFSET_TABLE_;
    }
LAB_00260ab8:
    iVar2 = (int)(param_1 * 1.442695 +
                 *(float *)((longlong)&_L__anon_973091888 + (ulonglong)uVar1 * 4));
  }
  param_1 = param_1 + (float)iVar2 * -0.69314575;
  fVar3 = (float)iVar2 * 1.4286068e-06;
  fVar4 = param_1 - fVar3;
LAB_00260b30:
  fVar5 = fVar4 - fVar4 * fVar4 * (fVar4 * fVar4 * -0.0027667333 + 0.16666625);
  if (iVar2 == 0) {
    return (undefined **)&_LCPI220_1;
  }
  FUN_00260bec(param_1 + ((fVar4 * fVar5) / (2.0 - fVar5) - fVar3) + 1.0);
  return (undefined **)&_LCPI220_1;
}

