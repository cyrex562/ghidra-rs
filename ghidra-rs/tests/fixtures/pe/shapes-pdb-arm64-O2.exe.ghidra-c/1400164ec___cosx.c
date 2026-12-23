
compiler_rt_f80__struct_2_Abi __cosx(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  uint in_w1;
  compiler_rt_f80__struct_2_Abi **ppcVar2;
  compiler_rt_f80__struct_2_Abi cVar3;
  compiler_rt_f80__struct_2_Abi *local_90;
  ushort local_88;
  compiler_rt_f80__struct_2_Abi *local_80;
  undefined2 local_78;
  float10 *local_70;
  int iStack_68;
  compiler_rt_f80__struct_2_Abi *local_60;
  compiler_rt_f80__struct_2_Abi *local_58;
  compiler_rt_f80__struct_2_Abi *local_50;
  compiler_rt_f80__struct_2_Abi *pcStack_48;
  compiler_rt_f80__struct_2_Abi *local_40;
  ushort local_38;
  compiler_rt_f80__struct_2_Abi *local_30;
  ushort local_28;
  
  uVar1 = in_w1 & 0x7fff;
  local_88 = (ushort)in_w1;
  local_90 = param_1;
  if (uVar1 == 0x7fff) {
    local_28 = local_88 ^ 0x8000;
    local_40 = param_1;
    local_38 = local_88;
  }
  else {
    if (((param_1 == (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235) && (uVar1 == 0x3ffe)) ||
       (0x3ffe < (ulonglong)uVar1 ||
        CARRY8((ulonglong)uVar1 - 0x3fff,
               (ulonglong)((compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c234 < param_1)))) {
      uVar1 = rem_pio2l__func_42((float10 *)&local_90,(float10 (*) [2])&local_80);
      uVar1 = uVar1 & 3;
      if (uVar1 < 2) {
        if (uVar1 != 0) {
          sinx((float10 *)&local_30,(float10 *)&local_80,local_70,iStack_68);
          goto LAB_14001660c;
        }
        ppcVar2 = &local_58;
        cosx((float10 *)&local_60,(float10 *)&local_80,local_70);
      }
      else if (uVar1 == 2) {
        cosx((float10 *)&local_30,(float10 *)&local_80,local_70);
LAB_14001660c:
        ppcVar2 = &local_40;
        local_40 = (compiler_rt_f80__struct_2_Abi *)(CONCAT62(local_40._2_6_,local_28) ^ 0x8000);
        local_60 = local_30;
      }
      else {
        ppcVar2 = &pcStack_48;
        sinx((float10 *)&local_50,(float10 *)&local_80,local_70,iStack_68);
        local_60 = local_50;
      }
      local_78 = *(undefined2 *)ppcVar2;
      local_80 = local_60;
      goto LAB_140016644;
    }
    if (0x3fbe < uVar1) {
      cosx((float10 *)&local_80,(float10 *)&local_90,(float10 *)0x0);
      goto LAB_140016644;
    }
    local_40 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_38 = 0x3fff;
    local_28 = local_88;
  }
  local_30 = param_1;
  add_f80((float10 *)&local_80,(float10 *)&local_40,(float10 *)&local_30);
LAB_140016644:
  cVar3.exponent = local_78;
  cVar3.mantissa = (ulong64)local_80;
  cVar3._10_6_ = 0;
  return cVar3;
}

