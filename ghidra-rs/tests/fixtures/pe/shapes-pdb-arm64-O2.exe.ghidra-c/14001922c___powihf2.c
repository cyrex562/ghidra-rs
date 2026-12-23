
float2 __powihf2(float2 param_1,int param_2)

{
  uint uVar1;
  float2 fVar2;
  float2 fVar3;
  
  fVar3 = FLOAT_UNKNOWN;
  if ((param_2 & 1U) != 0) {
    fVar3 = param_1;
  }
  if (2 < param_2 + 1U) {
    uVar1 = param_2;
    do {
      uVar1 = (int)uVar1 / 2;
      param_1 = (float2)((float)param_1 * (float)param_1);
      if ((uVar1 & 1) != 0) {
        fVar3 = (float2)((float)fVar3 * (float)param_1);
      }
    } while (2 < uVar1 + 1);
  }
  fVar2 = (float2)(1.0 / (float)fVar3);
  if (-1 < param_2) {
    fVar2 = fVar3;
  }
  return fVar2;
}

