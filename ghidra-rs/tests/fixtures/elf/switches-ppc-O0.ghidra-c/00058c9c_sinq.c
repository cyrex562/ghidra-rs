
compiler_rt_f128__struct_0_Abi__struct_1 *
sinq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
    compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___01;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_f128__struct_0_Abi__struct_1 *a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_78;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_74;
  f128 local_68 [2];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_48 [18];
  
                    /* Unresolved local var: f128[2] y@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  local_78 = __return_storage_ptr__;
  local_74 = x;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  if (uVar2 == 0x7fff) {
    local_48[0] = __subtf3(__return_storage_ptr__,x,in__r5);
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
        local_48[0] = __return_storage_ptr__;
      }
      else {
        a = x;
        b = in__r5;
                    /* Unresolved local var: f64 S9@[???]
                       Unresolved local var: f64 S10@[???]
                       Unresolved local var: f64 S11@[???]
                       Unresolved local var: f64 S12@[???] */
        __return_storage_ptr___00 = __multf3(__return_storage_ptr__,x,in__r5);
        a_00 = a;
        b_00 = b;
        __return_storage_ptr___01 = __multf3(__return_storage_ptr___00,a,b);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfb47619,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xe2627fc,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xd0000000);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fbd71b8,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xee2094ba,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xe0000000);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfc62f49,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb46796fe,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x30000000);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fce952c,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x77030a96,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x9d8ab423);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfd6ae7f,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3e733b81,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xdc97972a);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fde6124,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x613a86d0,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x97c5c00c);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe5ae64,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x567f544e,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x38fe7342);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec71de,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3a556c73,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x38faac1c);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbff2a01a,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1a01a01,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa01a01a0);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff81111,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111);
        __multf3(__return_storage_ptr___00,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbffc5555,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555);
        __multf3(__return_storage_ptr___01,a_00,b_00);
        local_48[0] = __addtf3(__return_storage_ptr__,x,in__r5);
      }
    }
    else {
      uVar2 = rem_pio2l__func_33((f128 *)&local_78,&local_68);
      uVar2 = uVar2 & 3;
      if (uVar2 < 2) {
        if (uVar2 == 0) {
          sinq((f128 *)local_48,(i32)local_68);
        }
        else {
          cosq((f128 *)local_48);
        }
      }
      else {
        if (uVar2 == 2) {
          sinq((f128 *)local_48,(i32)local_68);
        }
        else {
          cosq((f128 *)local_48);
        }
        local_48[0] = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_48[0] ^ 0x80000000);
      }
    }
  }
  return local_48[0];
}

