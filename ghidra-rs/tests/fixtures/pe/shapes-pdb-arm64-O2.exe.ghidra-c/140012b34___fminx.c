
compiler_rt_f80__struct_2_Abi
__fminx(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  compiler_rt_f80__struct_2_Abi *in_x2;
  ushort in_w3;
  uint uVar1;
  compiler_rt_f80__struct_2_Abi **ppcVar2;
  uint uVar3;
  compiler_rt_f80__struct_2_Abi cVar4;
  compiler_rt_f80__struct_2_Abi *local_30;
  short local_28;
  unkuint10 local_20;
  
  ppcVar2 = &local_30;
  local_28 = (short)param_2;
  uVar1 = (uint)param_2 & 0xffff;
  local_30 = param_1;
  if (((~uVar1 & 0x7fff) != 0) || (param_1 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000))
  {
    uVar3 = (uint)in_w3;
    if (((~uVar3 & 0x7fff) == 0) && (in_x2 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000))
    goto LAB_140012c40;
    if ((uVar3 ^ uVar1) >> 0xf != 0) {
      ppcVar2 = &local_30;
      if (((ulonglong)param_2 & 0x8000) == 0) {
        ppcVar2 = (compiler_rt_f80__struct_2_Abi **)&local_20;
      }
      goto LAB_140012c40;
    }
    if (((((((uVar1 ^ 0xffffffff) & 0x7fff) != 0) ||
          (param_1 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) &&
         ((((uVar3 ^ 0xffffffff) & 0x7fff) != 0 ||
          (in_x2 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)))) &&
        ((param_1 != (compiler_rt_f80__struct_2_Abi *)0x0 ||
         in_x2 != (compiler_rt_f80__struct_2_Abi *)0x0) || ((uVar3 | uVar1) & 0x7fff) != 0)) &&
       ((param_1 != in_x2 || (uVar1 != uVar3)))) {
      if (((uint)param_2 & 0x8000) == (uVar3 & 0x8000)) {
        if ((((ulonglong)param_2 & 0x8000) != 0) !=
            (!CARRY8((ulonglong)param_2 & 0xffff,~(ulonglong)in_w3) &&
            !CARRY8(((ulonglong)param_2 & 0xffff) + ~(ulonglong)in_w3,(ulonglong)(in_x2 <= param_1))
            )) goto LAB_140012c40;
      }
      else if ((short)param_2 < (short)in_w3) goto LAB_140012c40;
    }
  }
  ppcVar2 = (compiler_rt_f80__struct_2_Abi **)&local_20;
LAB_140012c40:
  cVar4._10_6_ = 0;
  cVar4._0_10_ = *(unkuint10 *)ppcVar2;
  return cVar4;
}

