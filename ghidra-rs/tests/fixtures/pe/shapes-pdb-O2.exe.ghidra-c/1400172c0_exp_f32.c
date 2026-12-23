
float __cdecl exp_f32(float param_1)

{
  uint uVar1;
  float fVar2;
  int iVar3;
  float fVar4;
  float fVar5;
  
  if (NAN(param_1)) {
    return param_1;
  }
  uVar1 = -((int)param_1 >> 0x1f);
  fVar2 = ABS(param_1);
  if ((uint)fVar2 < 0x42aeac50) {
    if ((uint)fVar2 < 0x3eb17219) {
      if ((uint)fVar2 < 0x39000001) {
        return param_1 + 1.0;
      }
      iVar3 = 0;
      fVar4 = 0.0;
      fVar2 = param_1;
      goto LAB_1400173a9;
    }
    if (0x3f851592 < (uint)fVar2) goto LAB_140017368;
    iVar3 = (uVar1 ^ 1) + ((int)param_1 >> 0x1f);
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return param_1;
    }
    if (-1 < (int)param_1 && 0x42b17217 < (uint)fVar2) {
      return param_1 * 1.7014118e+38;
    }
    if (((int)param_1 < 0) && (0x42cff1b4 < (uint)fVar2)) {
      return 0.0;
    }
LAB_140017368:
    iVar3 = (int)(param_1 * 1.442695 + *(float *)(&DAT_140033330 + (ulonglong)uVar1 * 4));
  }
  param_1 = param_1 + (float)iVar3 * -0.69314575;
  fVar4 = (float)iVar3 * 1.4286068e-06;
  fVar2 = param_1 - fVar4;
LAB_1400173a9:
  fVar5 = fVar2 - (fVar2 * fVar2 * -0.0027667333 + 0.16666625) * fVar2 * fVar2;
  fVar2 = ((fVar2 * fVar5) / (2.0 - fVar5) - fVar4) + param_1 + 1.0;
  if (iVar3 == 0) {
    return fVar2;
  }
  fVar2 = ldexp__func_86(fVar2,iVar3);
  return fVar2;
}

