
compiler_rt_f128__struct_0_Abi__struct_1 *
__extendxftf2(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
             compiler_rt_f80__struct_2_Abi *a)

{
  undefined4 in_register_00000018;
  uint uVar1;
  undefined4 in_register_00000020;
  uint in__r5;
  
  uVar1 = in__r5 & 0x7fff;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u128 abs_result@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u16 sign@[???] */
  if ((uVar1 == 0) &&
     (CONCAT44(in_register_00000020,a) == 0 &&
      CONCAT44(in_register_00000018,__return_storage_ptr__) == 0)) {
    uVar1 = 0;
  }
  else if (uVar1 == 0x7fff) {
    uVar1 = (uint)__return_storage_ptr__ >> 0xf | 0x7fff0000;
  }
  else if ((int)__return_storage_ptr__ < 0) {
    uVar1 = uVar1 << 0x10 | (uint)__return_storage_ptr__ >> 0xf & 0xffff;
  }
  else {
    uVar1 = (uint)__return_storage_ptr__ >> 0xf;
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar1 | (in__r5 & 0x8000) << 0x10);
}

