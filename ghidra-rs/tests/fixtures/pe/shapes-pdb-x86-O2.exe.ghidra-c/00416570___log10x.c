
float10 * __cdecl __log10x(float10 *__return_storage_ptr__,float10 param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  float10 *pfVar3;
  undefined4 in_stack_00000008;
  undefined2 in_stack_ffffffbe;
  undefined2 in_stack_ffffffc0;
  undefined2 in_stack_ffffffc2;
  float16 *in_stack_ffffffc4;
  undefined4 in_stack_ffffffc8;
  undefined4 local_34;
  float10 *local_30 [2];
  undefined4 local_28;
  undefined4 local_24;
  
  __extendxftf2((float16 *)(local_30 + -4),
                (float10)CONCAT28(in_stack_ffffffc0,
                                  CONCAT26(in_stack_ffffffbe,
                                           CONCAT24(param_1._0_2_,in_stack_00000008))));
  auVar2._4_2_ = in_stack_ffffffc0;
  auVar2._0_4_ = local_34;
  auVar2._6_2_ = in_stack_ffffffc2;
  auVar2._8_4_ = in_stack_ffffffc4;
  auVar2._12_4_ = in_stack_ffffffc8;
  log10_f128(in_stack_ffffffc4,(float16)auVar2);
  auVar1._4_2_ = (short)local_24;
  auVar1._0_4_ = local_28;
  auVar1._6_2_ = (short)((uint)local_24 >> 0x10);
  auVar1._8_2_ = in_stack_ffffffc0;
  auVar1._10_2_ = in_stack_ffffffc2;
  auVar1._12_4_ = in_stack_ffffffc4;
  pfVar3 = __trunctfxf2(local_30[0],(float16)auVar1);
  return pfVar3;
}

