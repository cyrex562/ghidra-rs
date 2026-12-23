
compiler_rt_f128__struct_0_Abi__struct_1 *
__subtf3(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
        compiler_rt_f128__struct_0_Abi__struct_1 *a,compiler_rt_f128__struct_0_Abi__struct_1 *b)

{
  uint in__r7;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_38;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_34;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_30;
  uint local_28;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_18 [6];
  
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_28 = in__r7 ^ 0x80000000;
  local_38 = __return_storage_ptr__;
  local_34 = a;
  local_30 = b;
  add_f128((f128 *)local_18,(f128 *)&local_38);
  return local_18[0];
}

