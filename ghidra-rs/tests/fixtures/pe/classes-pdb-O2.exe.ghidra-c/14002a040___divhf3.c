
float2 __cdecl __divhf3(float2 param_1,float2 param_2)

{
  float2 fVar1;
  float fVar2;
  float fVar3;
  
  fVar2 = __extendhfsf2(param_1);
  fVar3 = __extendhfsf2(param_1);
  fVar2 = div_f32(fVar2,fVar3);
  fVar1 = __truncsfhf2(fVar2);
  return fVar1;
}

