
float16 * __cdecl __negtf2(float16 *__return_storage_ptr__,float16 param_1)

{
  undefined4 in_stack_0000001c;
  uint in_stack_00000020;
  
  *(uint *)((int)__return_storage_ptr__ + 0xc) = in_stack_00000020 ^ 0x80000000;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = in_stack_0000001c;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = param_1._12_4_;
  *(undefined4 *)__return_storage_ptr__ = param_1._8_4_;
  return __return_storage_ptr__;
}

