
compiler_rt_f128__struct_0_Abi__struct_1 tanq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x1;
  ushort uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_70 [2];
  longdouble *local_60;
  longdouble *plStack_58;
  int local_50;
  compiler_rt_f128__struct_0_Abi__struct_1 local_40;
  
  uVar2 = (ushort)((ulonglong)in_x1 >> 0x30) & 0x7fff;
  local_70[0] = param_1;
  if (uVar2 == 0x7fff) {
    local_40 = __subtf3(param_1,in_x1);
  }
  else {
    cVar1 = __cmptf2(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                             ((ulonglong)in_x1 & 0x7fffffffffffffff));
    if ((int)cVar1 < 0) {
      if (uVar2 < 0x3fc7) {
        if (((ulonglong)in_x1 & 0x7fff000000000000) == 0) {
          __multf3(param_1,in_x1);
        }
        else {
          __addtf3(param_1,in_x1);
        }
        local_40.hi = (ulong64)in_x1;
        local_40.lo = (ulong64)param_1;
      }
      else {
        tanq((longdouble *)&local_60,(longdouble *)param_1,(longdouble *)in_x1,0);
        local_40.hi = (ulong64)plStack_58;
        local_40.lo = (ulong64)local_60;
      }
    }
    else {
      rem_pio2l__func_39((longdouble *)local_70,(longdouble (*) [2])&local_60);
      tanq((longdouble *)&local_40,local_60,plStack_58,local_50);
    }
  }
  return local_40;
}

