
compiler_rt_comparef_Order
__cmpxf2(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  uint uVar1;
  compiler_rt_f80__struct_2_Abi *in_x2;
  uint in_w3;
  compiler_rt_comparef_Order cVar2;
  
  uVar1 = (uint)param_2;
  if (((((uVar1 ^ 0xffffffff) & 0x7fff) == 0) &&
      (param_1 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) ||
     ((((in_w3 & 0xffff ^ 0xffffffff) & 0x7fff) == 0 &&
      (in_x2 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)))) {
    return gt;
  }
  if (((param_1 == (compiler_rt_f80__struct_2_Abi *)0x0 &&
       in_x2 == (compiler_rt_f80__struct_2_Abi *)0x0) && ((in_w3 | uVar1) & 0x7fff) == 0) ||
     ((param_1 == in_x2 && ((uVar1 & 0xffff) == (in_w3 & 0xffff))))) {
    return eq;
  }
  if ((uVar1 & 0x8000) == (in_w3 & 0x8000)) {
    cVar2 = gt;
    if ((((ulonglong)param_2 & 0x8000) != 0) !=
        (!CARRY8((ulonglong)param_2 & 0xffff,~((ulonglong)in_w3 & 0xffff)) &&
        !CARRY8(((ulonglong)param_2 & 0xffff) + ~((ulonglong)in_w3 & 0xffff),
                (ulonglong)(in_x2 <= param_1)))) {
      cVar2 = lt;
    }
    return cVar2;
  }
  cVar2 = gt;
  if ((short)param_2 < (short)in_w3) {
    cVar2 = lt;
  }
  return cVar2;
}

