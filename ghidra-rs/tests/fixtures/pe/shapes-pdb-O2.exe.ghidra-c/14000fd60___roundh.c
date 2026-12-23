
float2 __cdecl __roundh(float2 param_1)

{
  float2 fVar1;
  uint uVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  
  fVar3 = __extendhfsf2(param_1);
  uVar2 = (uint)fVar3 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    fVar4 = ABS(fVar3);
    if (0x7d < uVar2) {
      fVar5 = (fVar4 + 8388608.0 + -8388608.0) - fVar4;
      if (fVar5 <= 0.5) {
        fVar4 = fVar4 + fVar5;
        if (fVar5 <= -0.5) {
          fVar4 = fVar4 + 1.0;
        }
      }
      else {
        fVar4 = fVar4 + fVar5 + -1.0;
      }
      if ((int)fVar3 < 0) {
        fVar4 = -fVar4;
      }
      fVar1 = __truncsfhf2(fVar4);
      return fVar1;
    }
    fVar3 = fVar3 * 0.0;
  }
  fVar1 = __truncsfhf2(fVar3);
  return fVar1;
}

