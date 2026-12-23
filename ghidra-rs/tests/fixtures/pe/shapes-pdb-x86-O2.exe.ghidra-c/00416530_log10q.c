
float16 * __cdecl log10q(float16 *__return_storage_ptr__,float16 param_1)

{
  undefined1 auVar1 [16];
  undefined4 in_stack_00000020;
  undefined4 in_stack_ffffffd0;
  undefined4 in_stack_ffffffd4;
  undefined4 in_stack_ffffffd8;
  undefined4 uStack_24;
  
  auVar1._4_4_ = in_stack_ffffffd0;
  auVar1._0_4_ = in_stack_00000020;
  auVar1._8_4_ = in_stack_ffffffd4;
  auVar1._12_4_ = in_stack_ffffffd8;
  log10_f128(param_1._12_4_,(float16)auVar1);
  *(undefined4 *)__return_storage_ptr__ = in_stack_ffffffd0;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = in_stack_ffffffd4;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = in_stack_ffffffd8;
  *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = uStack_24;
  return __return_storage_ptr__;
}

