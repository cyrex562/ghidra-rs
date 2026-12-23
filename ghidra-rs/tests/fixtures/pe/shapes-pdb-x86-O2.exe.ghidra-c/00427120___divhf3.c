
float2 __cdecl __divhf3(float2 param_1,float2 param_2)

{
  float2 fVar1;
  float fVar2;
  undefined4 in_stack_ffffffc0;
  undefined2 uVar4;
  float fVar3;
  
  uVar4 = (undefined2)((uint)in_stack_ffffffc0 >> 0x10);
  fVar2 = __extendhfsf2(param_1);
  fVar3 = (float)CONCAT22(uVar4,param_2);
  __extendhfsf2(param_2);
  div_f32(fVar3,fVar2);
  fVar1 = __truncsfhf2(fVar2);
  return fVar1;
}

