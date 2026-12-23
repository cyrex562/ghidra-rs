
ulonglong FUN_18000f298(ulonglong param_1)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  
  fVar2 = (float)param_1;
  uVar1 = (uint)fVar2 >> 0x17 & 0xff;
  if (0x95 < uVar1) {
    return param_1;
  }
  fVar4 = ABS(fVar2);
  if (uVar1 < 0x7e) {
    return (ulonglong)(uint)(fVar2 * 0.0);
  }
  fVar5 = (fVar4 + 8388608.0 + -8388608.0) - fVar4;
  if (fVar5 <= 0.5) {
    fVar3 = fVar4 + fVar5;
    if (-0.5 < fVar5) goto LAB_18000f318;
    fVar3 = 1.0;
  }
  else {
    fVar3 = -1.0;
  }
  fVar3 = fVar4 + fVar5 + fVar3;
LAB_18000f318:
  fVar4 = -fVar3;
  if (-1 < (int)fVar2) {
    fVar4 = fVar3;
  }
  return (ulonglong)(uint)fVar4;
}

