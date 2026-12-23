
undefined1
sincosq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
       compiler_rt_f128__struct_0_Abi__struct_1 *param_2,
       compiler_rt_f128__struct_0_Abi__struct_1 *param_3)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x3;
  ushort uVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a0;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_98;
  compiler_rt_f128__struct_0_Abi__struct_1 local_90;
  longdouble *local_80;
  int iStack_78;
  ulong64 local_70;
  ulonglong uStack_68;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_60;
  ulonglong uStack_58;
  
  cVar4.hi = (ulong64)param_2;
  cVar4.lo = (ulong64)param_1;
  uVar3 = (ushort)((ulonglong)param_2 >> 0x30) & 0x7fff;
  local_a0 = param_1;
  pcStack_98 = param_2;
  if (uVar3 == 0x7fff) {
    local_90 = __subtf3(param_1,param_2);
    cVar4 = local_90;
  }
  else {
    cVar1 = __cmptf2(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                             ((ulonglong)param_2 & 0x7fffffffffffffff));
    if ((int)cVar1 < 0) {
      if (uVar3 < 0x3f8f) {
        if (((ulonglong)param_2 & 0x7fff000000000000) == 0) {
          local_90 = __multf3(param_1,param_2);
          local_60 = &local_90;
        }
        local_90 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
      }
      else {
        cVar4 = __multf3(param_1,param_2);
        cVar4.hi = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.hi;
        cVar4.lo = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.lo;
        cVar4 = __multf3(cVar4.lo,cVar4.hi);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xd000000000000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfb476190e2627fc);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xe000000000000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fbd71b8ee2094ba);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3000000000000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfc62f49b46796fe);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9d8ab423f5c47870,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fce952c77030a96);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xdc97972aded68d8d,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfd6ae7f3e733b81);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x97c5c00cfa3d6509,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fde6124613a86d0);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x38fe73426974ae93,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe5ae64567f544e);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x38faac1c557167fe,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec71de3a556c73);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xa01a01a019f8f785,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbff2a01a01a01a01);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x111111111111107f,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8111111111111);
        __multf3(cVar4.lo,cVar4.hi);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5555555555555555,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbffc555555555555);
        __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.lo,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.hi);
        cVar4 = __addtf3(param_1,param_2);
        cosq((longdouble *)&local_90,(longdouble *)&local_a0,(longdouble *)0x0);
      }
    }
    else {
      uVar2 = rem_pio2l__func_39((longdouble *)&local_a0,(longdouble (*) [2])&local_90);
      sinq((longdouble *)&local_70,(longdouble *)&local_90,local_80,iStack_78);
      cosq((longdouble *)&local_60,(longdouble *)&local_90,local_80);
      uVar2 = uVar2 & 3;
      if (uVar2 < 2) {
        if (uVar2 == 0) {
          cVar4.hi = uStack_68;
          cVar4.lo = local_70;
          local_90.hi = uStack_58;
          local_90.lo = (ulong64)local_60;
        }
        else {
          cVar4.hi = uStack_58;
          cVar4.lo = (ulong64)local_60;
          local_90.hi = uStack_68 ^ 0x8000000000000000;
          local_90.lo = local_70;
        }
      }
      else if (uVar2 == 2) {
        local_90.hi = uStack_58 ^ 0x8000000000000000;
        local_90.lo = (ulong64)local_60;
        cVar4.hi = uStack_68 ^ 0x8000000000000000;
        cVar4.lo = local_70;
      }
      else {
        local_90.hi = uStack_68;
        local_90.lo = local_70;
        cVar4.hi = uStack_58 ^ 0x8000000000000000;
        cVar4.lo = (ulong64)local_60;
      }
    }
  }
  *param_3 = cVar4;
  *in_x3 = local_90;
  return (char)local_90.lo;
}

