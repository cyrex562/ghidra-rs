
compiler_rt_f80__struct_2_Abi *
__negxf2(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a)

{
  undefined4 in__r5;
  undefined4 in__r6;
  ushort in__r7;
  
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = in__r6;
  *(undefined4 *)&__return_storage_ptr__->mantissa = in__r5;
  __return_storage_ptr__->exponent = in__r7 ^ 0x8000;
  return __return_storage_ptr__;
}

