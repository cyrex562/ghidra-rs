
compiler_rt_f128__struct_0_Abi__struct_1 cosq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  compiler_rt_f128__struct_0_Abi__struct_1 cVar1;
  compiler_rt_comparef_Order cVar2;
  uint uVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x1;
  ushort uVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_70 [2];
  compiler_rt_f128__struct_0_Abi__struct_1 local_60;
  longdouble *local_50;
  int iStack_48;
  ulong64 local_40;
  ulonglong local_38;
  
  uVar4 = (ushort)((ulonglong)in_x1 >> 0x30) & 0x7fff;
  local_70[0] = param_1;
  if (uVar4 == 0x7fff) {
    cVar5 = __subtf3(param_1,in_x1);
    return cVar5;
  }
  cVar2 = __cmptf2(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                           ((ulonglong)in_x1 & 0x7fffffffffffffff));
  if ((int)cVar2 < 0) {
    if (uVar4 < 0x3f8f) {
      cVar5 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
      return cVar5;
    }
    cosq((longdouble *)&local_60,(longdouble *)local_70,(longdouble *)0x0);
    return local_60;
  }
  uVar3 = rem_pio2l__func_39((longdouble *)local_70,(longdouble (*) [2])&local_60);
  uVar3 = uVar3 & 3;
  if (uVar3 < 2) {
    if (uVar3 != 0) {
      sinq((longdouble *)&local_40,(longdouble *)&local_60,local_50,iStack_48);
LAB_1400164b4:
      cVar5.hi = local_38 ^ 0x8000000000000000;
      cVar5.lo = local_40;
      return cVar5;
    }
    cosq((longdouble *)&local_40,(longdouble *)&local_60,local_50);
  }
  else {
    if (uVar3 == 2) {
      cosq((longdouble *)&local_40,(longdouble *)&local_60,local_50);
      goto LAB_1400164b4;
    }
    sinq((longdouble *)&local_40,(longdouble *)&local_60,local_50,iStack_48);
  }
  cVar1.hi = local_38;
  cVar1.lo = local_40;
  return cVar1;
}

