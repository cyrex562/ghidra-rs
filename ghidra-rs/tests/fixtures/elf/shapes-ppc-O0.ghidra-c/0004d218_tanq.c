
compiler_rt_f128__struct_0_Abi__struct_1 *
tanq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
    compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_60;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_5c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_50 [8];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_30 [12];
  
                    /* Unresolved local var: f128[2] y@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  local_60 = __return_storage_ptr__;
  local_5c = x;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  if (uVar2 == 0x7fff) {
    local_30[0] = __subtf3(__return_storage_ptr__,x,in__r5);
  }
  else {
    cVar1 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)
                     ((uint)__return_storage_ptr__ & 0x7fffffff),x);
    if (cVar1 < eq) {
      if (uVar2 < 0x3fc7) {
        if (((uint)__return_storage_ptr__ >> 0x10 & 0x7fff) == 0) {
          __multf3(__return_storage_ptr__,x,in__r5);
        }
        else {
          __addtf3(__return_storage_ptr__,x,in__r5);
        }
        local_30[0] = __return_storage_ptr__;
      }
      else {
        tanq((i32)local_50);
        local_30[0] = local_50[0];
      }
    }
    else {
      rem_pio2l__func_33((f128 *)&local_60,(f128 (*) [2])local_50);
      tanq((i32)local_30);
    }
  }
  return local_30[0];
}

