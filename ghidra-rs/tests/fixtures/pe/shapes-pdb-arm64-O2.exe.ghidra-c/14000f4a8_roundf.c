
float roundf(float param_1)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  
  uVar1 = (uint)param_1 >> 0x17 & 0xff;
  if (0x95 < uVar1) {
    return param_1;
  }
  fVar3 = ABS(param_1);
  if (uVar1 < 0x7e) {
    return param_1 * 0.0;
  }
  fVar4 = (fVar3 + 8388608.0 + -8388608.0) - fVar3;
  if (fVar4 <= 0.5) {
    fVar2 = fVar3 + fVar4;
    if (-0.5 < fVar4) goto LAB_14000f528;
    fVar2 = 1.0;
  }
  else {
    fVar2 = -1.0;
  }
  fVar2 = fVar3 + fVar4 + fVar2;
LAB_14000f528:
  fVar3 = -fVar2;
  if (-1 < (int)param_1) {
    fVar3 = fVar2;
  }
  return fVar3;
}

