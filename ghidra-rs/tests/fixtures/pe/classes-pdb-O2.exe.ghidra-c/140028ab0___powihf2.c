
float2 __cdecl __powihf2(float2 param_1,int param_2)

{
  float2 fVar1;
  uint uVar2;
  uint uVar3;
  ushort in_XMM0_Wa;
  float fVar4;
  float fVar5;
  
  uVar2 = 0x3c00;
  if ((param_2 & 1U) != 0) {
    uVar2 = (uint)in_XMM0_Wa;
  }
  uVar3 = param_2 + 1;
  if (2 < uVar3) {
    uVar3 = param_2;
    do {
      uVar3 = (int)uVar3 / 2;
      fVar1 = (float2)uVar2;
      fVar4 = __extendhfsf2(fVar1);
      __truncsfhf2(fVar4 * fVar4);
      fVar4 = __extendhfsf2(fVar1);
      fVar5 = __extendhfsf2(fVar1);
      __truncsfhf2(fVar5 * fVar4);
      uVar2 = uVar3 + 1;
    } while (2 < uVar2);
  }
  fVar1 = (float2)uVar3;
  if (param_2 < 0) {
    fVar4 = __extendhfsf2((float2)uVar2);
    fVar1 = __truncsfhf2(1.0 / fVar4);
  }
  return fVar1;
}

