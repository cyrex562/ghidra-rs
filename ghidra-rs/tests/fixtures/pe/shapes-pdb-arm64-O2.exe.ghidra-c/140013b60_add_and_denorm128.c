
undefined1
add_and_denorm128(longdouble *param_1,longdouble *param_2,longdouble *param_3,int param_4)

{
  longlong lVar1;
  longlong lVar2;
  <NoType> <Var3;
  compiler_rt_comparef_Order cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x4;
  int in_w5;
  ulong64 uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 local_80;
  undefined8 local_70;
  undefined8 uStack_68;
  
  cVar6 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
  cVar6.hi = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.hi;
  cVar6.lo = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.lo;
  __subtf3(cVar6.lo,cVar6.hi);
  __subtf3(cVar6.lo,cVar6.hi);
  cVar7 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
  __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)(ulonglong)(uint)param_4,in_x4);
  cVar7 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar7.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar7.hi);
  cVar4 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar7.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar7.hi);
  if ((cVar4 != eq) &&
     ((((ulonglong)cVar6.lo & 1) == 0) != ((cVar6.hi._6_2_ & 0x7fff) + in_w5 != 0))) {
    lVar2 = (longlong)((ulonglong)cVar7.hi ^ (ulonglong)cVar6.hi) >> 0x3f;
    lVar1 = (longlong)&(cVar6.lo)->lo + lVar2 * 2;
    uVar5 = (longlong)cVar6.hi -
            (ulonglong)(cVar6.lo < (compiler_rt_f128__struct_0_Abi__struct_1 *)(lVar2 * -2));
    if (lVar1 == -1) {
      uVar5 = uVar5 + 1;
    }
    cVar6.hi = uVar5;
    cVar6.lo = lVar1 + 1;
  }
  local_80 = cVar6;
  <Var3 = ldexp__func_45((longdouble *)&local_70,(longdouble *)&local_80,in_w5);
  *(undefined8 *)((longlong)param_1 + 8) = uStack_68;
  *(undefined8 *)param_1 = local_70;
  return <Var3;
}

