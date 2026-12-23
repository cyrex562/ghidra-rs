
float exp_f32(float param_1)

{
  uint uVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  
  if (NAN(param_1)) goto LAB_1400156f0;
  fVar3 = ABS(param_1);
  uVar1 = -((int)param_1 >> 0x1f);
  if ((uint)fVar3 < 0x42aeac50) {
    if (0x3eb17218 < (uint)fVar3) {
      if (0x3f851592 < (uint)fVar3) goto LAB_140015628;
      iVar2 = (uVar1 ^ 1) + ((int)param_1 >> 0x1f);
      goto LAB_14001564c;
    }
    if ((uint)fVar3 < 0x39000001) {
      return param_1 + 1.0;
    }
    iVar2 = 0;
    fVar4 = 0.0;
    fVar3 = param_1;
  }
  else {
    if (0x7f800000 < (uint)fVar3) goto LAB_1400156f0;
    if ((-1 < (int)param_1) && (0x42b17217 < (uint)fVar3)) {
      return param_1 * 1.7014118e+38;
    }
    if (((int)param_1 < 0) && (0x42cff1b4 < (uint)fVar3)) {
      return 0.0;
    }
LAB_140015628:
    iVar2 = (int)(param_1 * 1.442695 + *(float *)(&DAT_14002c338 + (ulonglong)uVar1 * 4));
LAB_14001564c:
    fVar4 = (float)iVar2 * 1.4286068e-06;
    param_1 = param_1 + (float)iVar2 * -0.69314575;
    fVar3 = param_1 - fVar4;
  }
  fVar5 = fVar3 - fVar3 * fVar3 * (fVar3 * fVar3 * -0.0027667333 + 0.16666625);
  param_1 = param_1 + ((fVar3 * fVar5) / (2.0 - fVar5) - fVar4) + 1.0;
  if (iVar2 != 0) {
    fVar3 = ldexp__func_89(param_1,iVar2);
    return fVar3;
  }
LAB_1400156f0:
  return param_1;
}

