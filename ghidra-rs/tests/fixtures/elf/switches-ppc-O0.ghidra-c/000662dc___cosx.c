
compiler_rt_f80__struct_2_Abi *
__cosx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  compiler_rt_f80__struct_2_Abi *pcVar3;
  compiler_rt_f80__struct_2_Abi *in__r5;
  compiler_rt_f80__struct_2_Abi *in__r6;
  ushort in__r7;
  compiler_rt_f80__struct_2_Abi local_98;
  compiler_rt_f80__struct_2_Abi local_88;
  f80 local_78;
  undefined4 local_68;
  undefined4 local_64;
  uint local_60;
  undefined1 local_5c [8];
  undefined4 local_54;
  undefined1 local_50 [8];
  undefined1 local_48 [8];
  uint local_40;
  undefined1 local_3c [4];
  undefined1 local_38 [8];
  undefined1 local_30 [8];
  undefined4 local_28;
  undefined4 local_24;
  ushort local_20;
  
                    /* Unresolved local var: f80[2] y@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if ((in__r7 & 0x7fff) == 0x7fff) {
    __subxf3(&local_98,x,in__r5);
    pcVar3 = (compiler_rt_f80__struct_2_Abi *)(uint)local_98.exponent;
    goto LAB_00066590;
  }
  cVar1 = __cmpxf2(in__r5,in__r6);
  if (cVar1 < eq) {
    if ((in__r7 & 0x7fff) < 0x3fbf) {
      __addxf3(&local_88,in__r6,(compiler_rt_f80__struct_2_Abi *)0x80000000);
      pcVar3 = (compiler_rt_f80__struct_2_Abi *)(uint)local_88.exponent;
      local_98.mantissa._4_4_ = local_88.mantissa._4_4_;
      local_98.mantissa._0_4_ = local_88.mantissa._0_4_;
    }
    else {
      cosx((f80 *)&local_68,&local_78);
      pcVar3 = (compiler_rt_f80__struct_2_Abi *)(local_60 >> 0x10);
      local_98.mantissa._4_4_ = local_64;
      local_98.mantissa._0_4_ = local_68;
    }
    goto LAB_00066590;
  }
  uVar2 = rem_pio2l__func_36(&local_78,(f80 (*) [2])&local_68);
  uVar2 = uVar2 & 3;
  if (uVar2 < 2) {
    if (uVar2 == 0) {
      local_3c = (undefined1  [4])local_5c._0_4_;
      local_40 = local_60;
      local_48._4_4_ = local_64;
      local_48._0_4_ = local_68;
      local_38._0_4_ = local_5c._4_4_;
      local_38._4_4_ = local_54;
      local_30._0_4_ = local_50._0_4_;
      local_30._4_4_ = local_50._4_4_;
      cosx((f80 *)&local_28,(f80 *)local_48);
      goto LAB_00066584;
    }
    local_3c = (undefined1  [4])local_5c._0_4_;
    local_40 = local_60;
    local_48._4_4_ = local_64;
    local_48._0_4_ = local_68;
    local_38._0_4_ = local_5c._4_4_;
    local_38._4_4_ = local_54;
    local_30._0_4_ = local_50._0_4_;
    local_30._4_4_ = local_50._4_4_;
    sinx((f80 *)&local_28,(i32)local_48,(f80 *)local_38);
LAB_0006651c:
    pcVar3 = (compiler_rt_f80__struct_2_Abi *)(local_20 ^ 0xffff8000);
  }
  else {
    if (uVar2 == 2) {
      local_3c = (undefined1  [4])local_5c._0_4_;
      local_40 = local_60;
      local_48._4_4_ = local_64;
      local_48._0_4_ = local_68;
      local_38._0_4_ = local_5c._4_4_;
      local_38._4_4_ = local_54;
      local_30._0_4_ = local_50._0_4_;
      local_30._4_4_ = local_50._4_4_;
      cosx((f80 *)&local_28,(f80 *)local_48);
      goto LAB_0006651c;
    }
    local_3c = (undefined1  [4])local_5c._0_4_;
    local_40 = local_60;
    local_48._4_4_ = local_64;
    local_48._0_4_ = local_68;
    local_38._0_4_ = local_5c._4_4_;
    local_38._4_4_ = local_54;
    local_30._0_4_ = local_50._0_4_;
    local_30._4_4_ = local_50._4_4_;
    sinx((f80 *)&local_28,(i32)local_48,(f80 *)local_38);
LAB_00066584:
    pcVar3 = (compiler_rt_f80__struct_2_Abi *)(uint)local_20;
  }
  local_98.mantissa._4_4_ = local_24;
  local_98.mantissa._0_4_ = local_28;
LAB_00066590:
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_98.mantissa._4_4_;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_98.mantissa._0_4_;
  __return_storage_ptr__->exponent = (u16)pcVar3;
  return pcVar3;
}

