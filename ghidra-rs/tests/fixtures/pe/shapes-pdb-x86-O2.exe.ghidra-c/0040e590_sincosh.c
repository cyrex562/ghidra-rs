
undefined1 __cdecl sincosh(float2 param_1,float2 *param_2,float2 *param_3)

{
  undefined4 in_stack_ffffffc0;
  struct___f32__f32__ *psVar1;
  float in_stack_ffffffc4;
  undefined1 local_30;
  undefined1 uStack_2f;
  float local_28;
  float local_24;
  float2 local_20;
  
  psVar1 = (struct___f32__f32__ *)CONCAT22((short)((uint)in_stack_ffffffc0 >> 0x10),param_1);
  __extendhfsf2(param_1);
  sincos_f32(psVar1,in_stack_ffffffc4);
  __truncsfhf2(local_28);
  local_30 = SUB41(local_24,0);
  uStack_2f = (undefined1)((uint)local_24 >> 8);
  __truncsfhf2(local_24);
  local_20 = SUB42(local_28,0);
  *param_2 = local_20;
  *(undefined1 *)param_3 = local_30;
  *(undefined1 *)((int)param_3 + 1) = uStack_2f;
  return local_30;
}

