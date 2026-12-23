
void sincosq(compiler_rt_f128__struct_0_Abi__struct_1 *x,
            compiler_rt_f128__struct_0_Abi__struct_1 *r_sin,
            compiler_rt_f128__struct_0_Abi__struct_1 *r_cos)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  undefined4 in__r6;
  undefined4 *in__r7;
  undefined4 *in__r8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_90;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_8c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_88;
  undefined1 local_80 [8];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_78;
  undefined4 local_74;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_60;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_5c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_58;
  undefined4 local_54;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_50;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_4c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_48;
  undefined4 local_44;
  
                    /* Unresolved local var: f128 s@[???]
                       Unresolved local var: f128 c@[???] */
                    /* Unresolved local var: f128[2] y@[???]
                       Unresolved local var: f128 s@[???]
                       Unresolved local var: f128 c@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (uint)x >> 0x10 & 0x7fff;
  local_90 = x;
  local_8c = r_sin;
  local_88 = r_cos;
  if (uVar2 == 0x7fff) {
    local_4c = r_sin;
    local_48 = r_cos;
    local_44 = in__r6;
                    /* Unresolved local var: f128 result@[???] */
    local_80._0_4_ = __subtf3(x,r_sin,r_cos);
    x = (compiler_rt_f128__struct_0_Abi__struct_1 *)local_80._0_4_;
    r_sin = local_4c;
    r_cos = local_48;
    in__r6 = local_44;
  }
  else {
    cVar1 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)x & 0x7fffffff),r_sin);
    if (cVar1 < eq) {
      if (uVar2 < 0x3f8f) {
        if (((uint)x >> 0x10 & 0x7fff) == 0) {
          pcVar3 = r_sin;
          pcVar4 = r_cos;
          local_80._0_4_ = __multf3(x,r_sin,r_cos);
          local_50 = (compiler_rt_f128__struct_0_Abi__struct_1 *)local_80;
          local_80._4_4_ = pcVar3;
          local_78 = pcVar4;
        }
        local_4c = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        local_48 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        local_44 = 0;
        local_80._0_4_ =
             __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      }
      else {
        a = r_sin;
        b = r_cos;
                    /* Unresolved local var: f64 S9@[???]
                       Unresolved local var: f64 S10@[???]
                       Unresolved local var: f64 S11@[???]
                       Unresolved local var: f64 S12@[???] */
        __return_storage_ptr__ = __multf3(x,r_sin,r_cos);
        pcVar3 = a;
        pcVar4 = b;
        __return_storage_ptr___00 = __multf3(__return_storage_ptr__,a,b);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfb47619,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xe2627fc,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xd0000000);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fbd71b8,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xee2094ba,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xe0000000);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfc62f49,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb46796fe,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x30000000);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fce952c,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x77030a96,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x9d8ab423);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfd6ae7f,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3e733b81,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xdc97972a);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fde6124,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x613a86d0,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x97c5c00c);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe5ae64,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x567f544e,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x38fe7342);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec71de,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3a556c73,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x38faac1c);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbff2a01a,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1a01a01,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa01a01a0);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff81111,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111);
        __multf3(__return_storage_ptr__,a,b);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbffc5555,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555);
        __multf3(__return_storage_ptr___00,pcVar3,pcVar4);
        x = __addtf3(x,r_sin,r_cos);
        cosq((f128 *)local_80);
        local_4c = (compiler_rt_f128__struct_0_Abi__struct_1 *)local_80._4_4_;
        local_48 = local_78;
        local_44 = local_74;
      }
    }
    else {
      uVar2 = rem_pio2l__func_33((f128 *)&local_90,(f128 (*) [2])local_80);
      sinq((f128 *)&local_60,(i32)local_80);
      cosq((f128 *)&local_50);
      uVar2 = uVar2 & 3;
      r_sin = local_5c;
      r_cos = local_58;
      in__r6 = local_54;
      if (uVar2 < 2) {
        if (uVar2 == 0) {
          local_80._0_4_ = local_50;
          x = local_60;
        }
        else {
          local_80._0_4_ = (uint)local_60 ^ 0x80000000;
          x = local_50;
          r_sin = local_4c;
          r_cos = local_48;
          in__r6 = local_44;
          local_4c = local_5c;
          local_48 = local_58;
          local_44 = local_54;
        }
      }
      else if (uVar2 == 2) {
        x = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_60 ^ 0x80000000);
        local_80._0_4_ = (uint)local_50 ^ 0x80000000;
      }
      else {
        x = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_50 ^ 0x80000000);
        local_80._0_4_ = local_60;
        r_sin = local_4c;
        r_cos = local_48;
        in__r6 = local_44;
        local_4c = local_5c;
        local_48 = local_58;
        local_44 = local_54;
      }
    }
  }
  *in__r7 = x;
  in__r7[1] = r_sin;
  in__r7[2] = r_cos;
  in__r7[3] = in__r6;
  *in__r8 = local_80._0_4_;
  in__r8[1] = local_4c;
  in__r8[2] = local_48;
  in__r8[3] = local_44;
  return;
}

