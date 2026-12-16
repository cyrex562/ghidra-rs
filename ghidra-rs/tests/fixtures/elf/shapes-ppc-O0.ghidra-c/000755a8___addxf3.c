
compiler_rt_f80__struct_2_Abi *
__addxf3(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
        compiler_rt_f80__struct_2_Abi *b)

{
  compiler_rt_f80__struct_2_Abi *local_38 [8];
  compiler_rt_f80__struct_2_Abi *local_18;
  undefined4 local_14;
  u16 local_10;
  
  local_38[0] = b;
  add_f80((f80 *)&local_18,(f80 *)local_38);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_14;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = local_18;
  __return_storage_ptr__->exponent = local_10;
  return local_18;
}

