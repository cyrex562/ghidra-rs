
float2 __cdecl __fmah(float2 param_1,float2 param_2,float2 param_3)

{
  float2 fVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  
  fVar2 = __extendhfsf2(param_1);
  fVar3 = __extendhfsf2(param_1);
  fVar4 = __extendhfsf2(param_1);
  fVar1 = __truncsfhf2(fVar4 + fVar3 * fVar2);
  return fVar1;
}

