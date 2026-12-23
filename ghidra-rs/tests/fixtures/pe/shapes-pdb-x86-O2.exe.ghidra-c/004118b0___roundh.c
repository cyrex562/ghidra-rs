
float2 __cdecl __roundh(float2 param_1)

{
  float2 fVar1;
  uint uVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  
  fVar5 = __extendhfsf2(param_1);
  uVar2 = (uint)fVar5 >> 0x17 & 0xff;
  fVar3 = fVar5;
  if (uVar2 < 0x96) {
    fVar3 = ABS(fVar5);
    if (uVar2 < 0x7e) {
      fVar3 = fVar5 * 0.0;
    }
    else {
      fVar4 = (fVar3 + 8388608.0 + -8388608.0) - fVar3;
      if (fVar4 <= 0.5) {
        fVar3 = fVar3 + fVar4;
        if (fVar4 <= -0.5) {
          fVar3 = fVar3 + 1.0;
        }
      }
      else {
        fVar3 = fVar3 + fVar4 + -1.0;
      }
      if ((int)fVar5 < 0) {
        fVar3 = -fVar3;
      }
    }
  }
  fVar1 = __truncsfhf2(fVar3);
  return fVar1;
}

