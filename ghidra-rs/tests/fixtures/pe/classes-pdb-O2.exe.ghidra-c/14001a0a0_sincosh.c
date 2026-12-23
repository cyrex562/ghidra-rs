
undefined1 __cdecl sincosh(float2 param_1,float2 *param_2,float2 *param_3)

{
  undefined1 extraout_XMM0_Ba;
  float2 extraout_XMM0_Wa;
  undefined1 extraout_XMM0_Bb;
  float fVar1;
  struct___f32__f32__ local_40 [5];
  
  fVar1 = __extendhfsf2(param_1);
  sincos_f32(local_40,fVar1);
  __truncsfhf2(local_40[0]._);
  __truncsfhf2(local_40[0]._);
  *param_2 = extraout_XMM0_Wa;
  *(undefined1 *)param_3 = extraout_XMM0_Ba;
  *(undefined1 *)((longlong)param_3 + 1) = extraout_XMM0_Bb;
  return extraout_XMM0_Ba;
}

