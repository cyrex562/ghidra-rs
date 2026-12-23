
undefined1
sincosx(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2,
       compiler_rt_f80__struct_2_Abi *param_3)

{
  ushort uVar1;
  undefined1 uVar2;
  uint uVar3;
  undefined8 *in_x3;
  compiler_rt_f80__struct_2_Abi *pcVar4;
  compiler_rt_f80__struct_2_Abi *local_90;
  ushort local_88;
  undefined6 uStack_86;
  compiler_rt_f80__struct_2_Abi local_80;
  float10 *local_70;
  int iStack_68;
  compiler_rt_f80__struct_2_Abi *local_60;
  ushort local_58;
  compiler_rt_f80__struct_2_Abi *local_50;
  ushort local_48;
  
  uVar3 = (uint)param_2 & 0x7fff;
  uVar1 = (ushort)param_2;
  local_90 = param_1;
  local_88 = uVar1;
  if (uVar3 == 0x7fff) {
    local_48 = uVar1 ^ 0x8000;
    local_60 = param_1;
    local_58 = uVar1;
    local_50 = param_1;
    uVar2 = add_f80((float10 *)&local_80,(float10 *)&local_60,(float10 *)&local_50);
    pcVar4 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_80.exponent;
    param_1 = (compiler_rt_f80__struct_2_Abi *)local_80.mantissa;
  }
  else if (((param_1 == (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235) && (uVar3 == 0x3ffe))
          || (0x3ffe < (ulonglong)uVar3 ||
              CARRY8((ulonglong)uVar3 - 0x3fff,
                     (ulonglong)((compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c234 < param_1)))) {
    uVar3 = rem_pio2l__func_42((float10 *)&local_90,(float10 (*) [2])&local_80);
    sinx((float10 *)&local_60,(float10 *)&local_80,local_70,iStack_68);
    uVar2 = cosx((float10 *)&local_50,(float10 *)&local_80,local_70);
    uVar3 = uVar3 & 3;
    param_1 = local_60;
    local_80.mantissa = (ulong64)local_60;
    if (uVar3 < 2) {
      if (uVar3 == 0) {
        pcVar4 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_58;
        local_80.mantissa = (ulong64)local_50;
        local_80.exponent = local_48;
      }
      else {
        pcVar4 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_48;
        local_80.exponent = local_58 ^ 0x8000;
        param_1 = local_50;
      }
    }
    else if (uVar3 == 2) {
      pcVar4 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)local_58 ^ 0x8000);
      local_80.exponent = local_48 ^ 0x8000;
      local_80.mantissa = (ulong64)local_50;
    }
    else {
      pcVar4 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)local_48 ^ 0x8000);
      param_1 = local_50;
      local_80.exponent = local_58;
    }
  }
  else if (uVar3 < 0x3fbf) {
    pcVar4 = (compiler_rt_f80__struct_2_Abi *)CONCAT62(uStack_86,uVar1);
    if (((ulonglong)param_2 & 0x7fff) == 0) {
      local_80 = __mulxf3(param_1,pcVar4);
    }
    local_60 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_58 = 0x3fff;
    local_50 = param_1;
    local_48 = uVar1;
    uVar2 = add_f80((float10 *)&local_80,(float10 *)&local_60,(float10 *)&local_50);
  }
  else {
    sinx((float10 *)&local_50,(float10 *)&local_90,(float10 *)0x0,0);
    pcVar4 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_48;
    uVar2 = cosx((float10 *)&local_80,(float10 *)&local_90,(float10 *)0x0);
    param_1 = local_50;
  }
  param_3->mantissa = (ulong64)param_1;
  param_3->exponent = (ushort)pcVar4;
  *in_x3 = local_80.mantissa;
  *(ushort *)(in_x3 + 1) = local_80.exponent;
  return uVar2;
}

