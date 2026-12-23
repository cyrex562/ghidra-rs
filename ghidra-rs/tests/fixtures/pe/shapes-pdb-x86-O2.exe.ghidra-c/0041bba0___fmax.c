
float10 * __cdecl
__fmax(float10 *__return_storage_ptr__,float10 param_1,float10 param_2,float10 param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  float10 *pfVar5;
  undefined4 in_stack_00000008;
  undefined4 in_stack_00000016;
  undefined2 in_stack_ffffff7e;
  undefined2 in_stack_ffffff80;
  undefined6 in_stack_ffffff82;
  undefined4 in_stack_ffffff88;
  undefined1 local_60 [12];
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  float10 *local_30;
  undefined4 local_28;
  undefined4 local_24;
  
  __extendxftf2((float16 *)local_60,
                (float10)CONCAT28(in_stack_ffffff80,
                                  CONCAT26(in_stack_ffffff7e,
                                           CONCAT24(param_1._0_2_,in_stack_00000008))));
  __extendxftf2((float16 *)&local_50,
                (float10)CONCAT28(in_stack_ffffff80,
                                  CONCAT26(in_stack_ffffff7e,
                                           CONCAT24((short)((uint)in_stack_00000016 >> 0x10),
                                                    (int)(CONCAT46(in_stack_00000016,param_1._4_6_)
                                                         >> 0x20)))));
  __extendxftf2((float16 *)&local_40,
                (float10)CONCAT28(in_stack_ffffff80,
                                  CONCAT26(in_stack_ffffff7e,(int6)((unkuint10)param_2 >> 0x20))));
  auVar1._4_4_ = local_50;
  auVar1._0_4_ = local_54;
  auVar1._8_4_ = local_4c;
  auVar1._12_4_ = local_48;
  auVar2._4_4_ = local_40;
  auVar2._0_4_ = local_44;
  auVar2._8_4_ = local_3c;
  auVar2._12_4_ = local_38;
  auVar4._4_2_ = in_stack_ffffff80;
  auVar4._0_4_ = local_34;
  auVar4._6_6_ = in_stack_ffffff82;
  auVar4._12_4_ = in_stack_ffffff88;
  fma_f128((float16 *)local_60._4_4_,(float16)auVar1,(float16)auVar2,(float16)auVar4);
  auVar3._4_2_ = (short)local_24;
  auVar3._0_4_ = local_28;
  auVar3._6_2_ = (short)((uint)local_24 >> 0x10);
  auVar3._8_2_ = in_stack_ffffff80;
  auVar3._10_6_ = in_stack_ffffff82;
  pfVar5 = __trunctfxf2(local_30,(float16)auVar3);
  return pfVar5;
}

