
float2 __cdecl __tanh(float2 param_1)

{
  float2 fVar1;
  float fVar2;
  
  fVar2 = __extendhfsf2(param_1);
  fVar2 = tan_f32(fVar2);
  fVar1 = __truncsfhf2(fVar2);
  return fVar1;
}

