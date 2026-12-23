
float __cdecl roundf(float param_1)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  
  uVar1 = (uint)param_1 >> 0x17 & 0xff;
  fVar2 = param_1;
  if (uVar1 < 0x96) {
    fVar2 = ABS(param_1);
    if (uVar1 < 0x7e) {
      fVar2 = param_1 * 0.0;
    }
    else {
      fVar3 = (fVar2 + 8388608.0 + -8388608.0) - fVar2;
      if (fVar3 <= 0.5) {
        fVar2 = fVar2 + fVar3;
        if (fVar3 <= -0.5) {
          fVar2 = fVar2 + 1.0;
        }
      }
      else {
        fVar2 = fVar2 + fVar3 + -1.0;
      }
      if ((int)param_1 < 0) {
        fVar2 = -fVar2;
      }
    }
  }
  return fVar2;
}

