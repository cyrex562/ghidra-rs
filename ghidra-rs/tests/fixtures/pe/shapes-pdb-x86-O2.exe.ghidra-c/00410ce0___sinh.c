
float2 __cdecl __sinh(float2 param_1)

{
  float2 fVar1;
  float fVar2;
  undefined4 in_stack_fffffff4;
  float fVar3;
  
  fVar3 = (float)CONCAT22((short)((uint)in_stack_fffffff4 >> 0x10),param_1);
  fVar2 = __extendhfsf2(param_1);
  sin_f32(fVar3);
  fVar1 = __truncsfhf2(fVar2);
  return fVar1;
}

