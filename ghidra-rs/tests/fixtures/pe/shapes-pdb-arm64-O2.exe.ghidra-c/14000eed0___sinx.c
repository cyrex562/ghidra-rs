
compiler_rt_f80__struct_2_Abi __sinx(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  uint in_w1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_f80__struct_2_Abi cVar3;
  compiler_rt_f80__struct_2_Abi *local_90;
  undefined2 local_88;
  undefined6 uStack_86;
  compiler_rt_f80__struct_2_Abi *local_80;
  ulonglong uStack_78;
  float10 *local_70;
  int iStack_68;
  compiler_rt_f80__struct_2_Abi *local_60;
  ushort local_58;
  compiler_rt_f80__struct_2_Abi *local_50;
  ushort local_48;
  compiler_rt_f80__struct_2_Abi *local_40;
  undefined2 local_38;
  compiler_rt_f80__struct_2_Abi *local_30;
  ulonglong uStack_28;
  
  uVar1 = in_w1 & 0x7fff;
  local_88 = (undefined2)in_w1;
  local_90 = param_1;
  local_40 = param_1;
  local_38 = local_88;
  if (uVar1 == 0x7fff) {
    uStack_28 = CONCAT62(uStack_28._2_6_,local_88) ^ 0x8000;
    local_30 = param_1;
    add_f80((float10 *)&local_80,(float10 *)&local_40,(float10 *)&local_30);
  }
  else {
    if (((param_1 == (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235) && (uVar1 == 0x3ffe)) ||
       (0x3ffe < (ulonglong)uVar1 ||
        CARRY8((ulonglong)uVar1 - 0x3fff,
               (ulonglong)((compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c234 < param_1)))) {
      uVar1 = rem_pio2l__func_42((float10 *)&local_90,(float10 (*) [2])&local_80);
      uVar1 = uVar1 & 3;
      if (uVar1 < 2) {
        if (uVar1 == 0) {
          sinx((float10 *)&local_60,(float10 *)&local_80,local_70,iStack_68);
          pcVar2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_58;
          local_80 = local_60;
        }
        else {
          cosx((float10 *)&local_50,(float10 *)&local_80,local_70);
          pcVar2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_48;
          local_80 = local_50;
        }
      }
      else {
        if (uVar1 == 2) {
          sinx((float10 *)&local_30,(float10 *)&local_80,local_70,iStack_68);
        }
        else {
          cosx((float10 *)&local_30,(float10 *)&local_80,local_70);
        }
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)((ushort)uStack_28 ^ 0x8000);
        local_80 = local_30;
      }
      goto LAB_14000f0ac;
    }
    if (uVar1 < 0x3fdf) {
      pcVar2 = (compiler_rt_f80__struct_2_Abi *)CONCAT62(uStack_86,local_88);
      if (uVar1 == 0) {
        __mulxf3(param_1,pcVar2);
      }
      else {
        local_30 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
        uStack_28 = CONCAT62(uStack_28._2_6_,0x4077);
        add_f80((float10 *)&local_80,(float10 *)&local_40,(float10 *)&local_30);
      }
      local_80 = param_1;
      goto LAB_14000f0ac;
    }
    sinx((float10 *)&local_80,(float10 *)&local_90,(float10 *)0x0,0);
  }
  pcVar2 = (compiler_rt_f80__struct_2_Abi *)(uStack_78 & 0xffff);
LAB_14000f0ac:
  cVar3._8_8_ = (ulonglong)pcVar2 & 0xffff;
  cVar3.mantissa = (ulong64)local_80;
  return cVar3;
}

