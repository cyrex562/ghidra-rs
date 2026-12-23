
float16 * __cdecl __addtf3(float16 *__return_storage_ptr__,float16 param_1,float16 param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined4 in_stack_0000002c;
  undefined4 in_stack_00000030;
  undefined4 in_stack_ffffffd0;
  undefined4 in_stack_ffffffd4;
  undefined4 in_stack_ffffffd8;
  undefined4 uStack_24;
  
  auVar1._12_4_ = in_stack_0000002c;
  auVar1._0_12_ = SUB1612((undefined1  [16])param_2 >> 0x20,0);
  auVar2._4_4_ = in_stack_ffffffd0;
  auVar2._0_4_ = in_stack_00000030;
  auVar2._8_4_ = in_stack_ffffffd4;
  auVar2._12_4_ = in_stack_ffffffd8;
  add_f128(param_1._12_4_,(float16)auVar1,(float16)auVar2);
  *(undefined4 *)__return_storage_ptr__ = in_stack_ffffffd0;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = in_stack_ffffffd4;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = in_stack_ffffffd8;
  *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_24;
  return __return_storage_ptr__;
}

