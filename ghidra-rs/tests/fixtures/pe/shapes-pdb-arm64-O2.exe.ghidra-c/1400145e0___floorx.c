
compiler_rt_f80__struct_2_Abi __floorx(compiler_rt_f80__struct_2_Abi *param_1)

{
  ushort in_w1;
  uint uVar1;
  compiler_rt_f80__struct_2_Abi cVar2;
  compiler_rt_f80__struct_2_Abi *local_70;
  ushort local_68;
  compiler_rt_f80__struct_2_Abi *local_60;
  ushort local_58;
  compiler_rt_f80__struct_2_Abi *local_50;
  ulonglong uStack_48;
  
  uVar1 = (uint)in_w1;
  if (0x403d < (in_w1 & 0x7fff)) goto LAB_140014840;
  uVar1 = (uint)in_w1;
  if ((((in_w1 ^ 0xffff) & 0x7fff) != 0) ||
     (param_1 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) {
    if ((in_w1 & 0x7fff) == 0 && param_1 == (compiler_rt_f80__struct_2_Abi *)0x0)
    goto LAB_140014840;
    if ((param_1 == (compiler_rt_f80__struct_2_Abi *)0x0) && (in_w1 == 0)) {
      uVar1 = 0;
      param_1 = (compiler_rt_f80__struct_2_Abi *)0x0;
      goto LAB_140014840;
    }
  }
  local_70 = param_1;
  if ((short)in_w1 < 0) {
    local_60 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_58 = 0xc03e;
    add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
    local_60 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_70 = local_50;
    local_68 = (ushort)uStack_48;
    local_58 = 0x403e;
    add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
    local_58 = in_w1 & 0x7fff;
  }
  else {
    local_60 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_58 = 0x403e;
    add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
    local_60 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_70 = local_50;
    local_68 = (ushort)uStack_48;
    local_58 = 0xc03e;
    add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
    local_58 = in_w1 | 0x8000;
  }
  local_68 = (ushort)uStack_48;
  local_60 = param_1;
  add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
  if ((in_w1 & 0x7fff) < 0x3fff) {
    uVar1 = 0;
    if (0x7fffffff < (uint)(int)(short)in_w1) {
      uVar1 = 0xbfff;
    }
    param_1 = (compiler_rt_f80__struct_2_Abi *)0x0;
    if (0x7fffffff < (uint)(int)(short)in_w1) {
      param_1 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    }
  }
  else {
    if (((((((ushort)uStack_48 ^ 0xffff) & 0x7fff) == 0) &&
         (local_50 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) ||
        ((uStack_48 & 0x7fff) == 0 && local_50 == (compiler_rt_f80__struct_2_Abi *)0x0)) ||
       (((short)(ushort)uStack_48 < 0 ||
        (local_50 == (compiler_rt_f80__struct_2_Abi *)0x0 && (uStack_48 & 0xffff) == 0)))) {
      local_60 = local_50;
      local_58 = (ushort)uStack_48;
      local_70 = param_1;
      local_68 = in_w1;
    }
    else {
      local_60 = local_50;
      local_58 = (ushort)uStack_48;
      local_70 = param_1;
      add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
      local_60 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
      local_70 = local_50;
      local_68 = (ushort)uStack_48;
      local_58 = 0xbfff;
    }
    add_f80((float10 *)&local_50,(float10 *)&local_70,(float10 *)&local_60);
    uVar1 = (uint)(ushort)uStack_48;
    param_1 = local_50;
  }
LAB_140014840:
  cVar2._8_4_ = uVar1;
  cVar2.mantissa = (ulong64)param_1;
  cVar2._12_4_ = 0;
  return cVar2;
}

