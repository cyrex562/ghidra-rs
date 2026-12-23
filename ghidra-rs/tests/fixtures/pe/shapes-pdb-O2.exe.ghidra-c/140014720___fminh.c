
float2 __cdecl __fminh(float2 param_1,float2 param_2)

{
  float2 extraout_AX;
  float2 extraout_AX_00;
  float2 fVar1;
  float2 extraout_AX_01;
  ushort in_XMM0_Wa;
  float fVar2;
  ushort in_XMM1_Wa;
  
  fVar2 = __extendhfsf2(param_1);
  fVar1 = extraout_AX;
  if (!NAN(fVar2)) {
    fVar2 = __extendhfsf2(param_1);
    fVar1 = extraout_AX_00;
    if ((!NAN(fVar2)) && (fVar1 = (float2)(in_XMM1_Wa ^ in_XMM0_Wa), -1 < (short)fVar1)) {
      __extendhfsf2(param_1);
      __extendhfsf2(param_1);
      fVar1 = extraout_AX_01;
    }
  }
  return fVar1;
}

