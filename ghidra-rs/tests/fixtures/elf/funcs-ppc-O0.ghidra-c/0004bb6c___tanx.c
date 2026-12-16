
compiler_rt_f80__struct_2_Abi *
__tanx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  compiler_rt_f80__struct_2_Abi *x_;
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f80__struct_2_Abi *in__r5;
  compiler_rt_f80__struct_2_Abi *in__r6;
  ushort in__r7;
  compiler_rt_f80__struct_2_Abi *local_b0;
  compiler_rt_f80__struct_2_Abi *local_ac;
  u16 local_a8;
  undefined1 local_9c [20];
  compiler_rt_f80__struct_2_Abi local_88;
  f80 local_78;
  undefined1 local_68 [16];
  undefined4 local_58;
  undefined4 local_54;
  undefined1 local_50 [8];
  compiler_rt_f80__struct_2_Abi *local_48;
  compiler_rt_f80__struct_2_Abi *local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined1 local_30 [8];
  compiler_rt_f80__struct_2_Abi *local_28;
  compiler_rt_f80__struct_2_Abi *local_24;
  u16 local_20;
  
                    /* Unresolved local var: f80[2] y@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if ((in__r7 & 0x7fff) == 0x7fff) {
    x_ = __subxf3((compiler_rt_f80__struct_2_Abi *)&local_b0,x,in__r5);
  }
  else {
    cVar1 = __cmpxf2(in__r5,in__r6);
    if (cVar1 < eq) {
      if ((in__r7 & 0x7fff) < 0x3fdf) {
        if ((in__r7 & 0x7fff) == 0) {
          __mulxf3((compiler_rt_f80__struct_2_Abi *)(local_9c + 4),
                   (compiler_rt_f80__struct_2_Abi *)0x0,in__r5);
        }
        else {
          __addxf3(&local_88,(compiler_rt_f80__struct_2_Abi *)0x0,in__r5);
        }
        x_ = (compiler_rt_f80__struct_2_Abi *)local_9c;
        local_ac = in__r6;
        local_b0 = in__r5;
        local_a8 = in__r7;
      }
      else {
        x_ = (compiler_rt_f80__struct_2_Abi *)local_68;
        tanx((f80 *)x_,&local_78,0x11740);
        local_a8 = local_68._8_2_;
        local_ac = (compiler_rt_f80__struct_2_Abi *)local_68._4_4_;
        local_b0 = (compiler_rt_f80__struct_2_Abi *)local_68._0_4_;
      }
    }
    else {
      rem_pio2l__func_36(&local_78,(f80 (*) [2])local_68);
      x_ = (compiler_rt_f80__struct_2_Abi *)&local_28;
      local_48 = (compiler_rt_f80__struct_2_Abi *)local_68._0_4_;
      local_44 = (compiler_rt_f80__struct_2_Abi *)local_68._4_4_;
      local_40 = local_68._8_4_;
      local_3c = local_68._12_4_;
      local_38 = local_58;
      local_34 = local_54;
      local_30._0_4_ = local_50._0_4_;
      local_30._4_4_ = local_50._4_4_;
      tanx((f80 *)x_,(f80 *)&local_48,(i32)&local_38);
      local_ac = local_24;
      local_b0 = local_28;
      local_a8 = local_20;
    }
  }
  *(compiler_rt_f80__struct_2_Abi **)((int)&__return_storage_ptr__->mantissa + 4) = local_ac;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = local_b0;
  __return_storage_ptr__->exponent = local_a8;
  return x_;
}

