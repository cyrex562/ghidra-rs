
float2 __roundh(float2 param_1)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  
  fVar2 = (float)param_1;
  uVar1 = (uint)fVar2 >> 0x17 & 0xff;
  fVar4 = fVar2;
  if (0x95 < uVar1) goto LAB_14000f170;
  fVar4 = ABS(fVar2);
  if (uVar1 < 0x7e) {
    fVar4 = fVar2 * 0.0;
    goto LAB_14000f170;
  }
  fVar5 = (fVar4 + 8388608.0 + -8388608.0) - fVar4;
  if (fVar5 <= 0.5) {
    fVar3 = fVar4 + fVar5;
    if (fVar5 <= -0.5) {
      fVar3 = 1.0;
      goto LAB_14000f160;
    }
  }
  else {
    fVar3 = -1.0;
LAB_14000f160:
    fVar3 = fVar4 + fVar5 + fVar3;
  }
  fVar4 = -fVar3;
  if (-1 < (int)fVar2) {
    fVar4 = fVar3;
  }
LAB_14000f170:
  return (float2)fVar4;
}

