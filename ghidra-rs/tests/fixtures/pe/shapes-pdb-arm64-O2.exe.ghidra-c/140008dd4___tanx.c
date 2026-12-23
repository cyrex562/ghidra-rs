
compiler_rt_f80__struct_2_Abi __tanx(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  uint in_w1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_f80__struct_2_Abi cVar3;
  compiler_rt_f80__struct_2_Abi *local_70;
  undefined2 local_68;
  undefined6 uStack_66;
  compiler_rt_f80__struct_2_Abi *local_60;
  ulonglong uStack_58;
  float10 fStack_50;
  compiler_rt_f80__struct_2_Abi *local_40;
  undefined2 local_38;
  compiler_rt_f80__struct_2_Abi *local_30;
  ulonglong uStack_28;
  
  uVar1 = in_w1 & 0x7fff;
  local_68 = (undefined2)in_w1;
  local_70 = param_1;
  local_40 = param_1;
  local_38 = local_68;
  if (uVar1 == 0x7fff) {
    uStack_28 = CONCAT62(uStack_28._2_6_,local_68) ^ 0x8000;
    local_30 = param_1;
    add_f80((float10 *)&local_60,(float10 *)&local_40,(float10 *)&local_30);
  }
  else {
    if (((param_1 == (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235) && (uVar1 == 0x3ffe)) ||
       (0x3ffe < (ulonglong)uVar1 ||
        CARRY8((ulonglong)uVar1 - 0x3fff,
               (ulonglong)((compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c234 < param_1)))) {
      uVar1 = rem_pio2l__func_42((float10 *)&local_70,(float10 (*) [2])&local_60);
      tanx((float10 *)&local_30,(float10 *)&local_60,&fStack_50,uVar1 & 1);
      pcVar2 = (compiler_rt_f80__struct_2_Abi *)(uStack_28 & 0xffff);
      local_60 = local_30;
      goto LAB_140008ee8;
    }
    if (uVar1 < 0x3fdf) {
      pcVar2 = (compiler_rt_f80__struct_2_Abi *)CONCAT62(uStack_66,local_68);
      if (uVar1 == 0) {
        __mulxf3(param_1,pcVar2);
      }
      else {
        local_30 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
        uStack_28 = CONCAT62(uStack_28._2_6_,0x4077);
        add_f80((float10 *)&local_60,(float10 *)&local_40,(float10 *)&local_30);
      }
      local_60 = param_1;
      goto LAB_140008ee8;
    }
    tanx((float10 *)&local_60,(float10 *)&local_70,(float10 *)&DAT_1400267e8,0);
  }
  pcVar2 = (compiler_rt_f80__struct_2_Abi *)(uStack_58 & 0xffff);
LAB_140008ee8:
  cVar3._8_8_ = (ulonglong)pcVar2 & 0xffff;
  cVar3.mantissa = (ulong64)local_60;
  return cVar3;
}

