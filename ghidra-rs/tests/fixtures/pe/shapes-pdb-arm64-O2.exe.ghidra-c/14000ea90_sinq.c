
compiler_rt_f128__struct_0_Abi__struct_1 sinq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  ushort uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_90 [2];
  longdouble local_80;
  longdouble *local_70;
  int iStack_68;
  compiler_rt_f128__struct_0_Abi__struct_1 local_58;
  
  uVar5 = (ushort)((ulonglong)in_x1 >> 0x30) & 0x7fff;
  local_90[0] = param_1;
  if (uVar5 == 0x7fff) {
    local_58 = __subtf3(param_1,in_x1);
  }
  else {
    cVar1 = __cmptf2(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                             ((ulonglong)in_x1 & 0x7fffffffffffffff));
    if ((int)cVar1 < 0) {
      if (uVar5 < 0x3fc7) {
        if (((ulonglong)in_x1 & 0x7fff000000000000) == 0) {
          __multf3(param_1,in_x1);
        }
        else {
          __addtf3(param_1,in_x1);
        }
        local_58.hi = (ulong64)in_x1;
        local_58.lo = (ulong64)param_1;
      }
      else {
        cVar6 = __multf3(param_1,in_x1);
        pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.hi;
        pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.lo;
        cVar6 = __multf3(pcVar3,pcVar4);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xd000000000000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfb476190e2627fc);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xe000000000000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fbd71b8ee2094ba);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3000000000000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfc62f49b46796fe);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9d8ab423f5c47870,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fce952c77030a96);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xdc97972aded68d8d,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfd6ae7f3e733b81);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x97c5c00cfa3d6509,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fde6124613a86d0);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x38fe73426974ae93,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe5ae64567f544e);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x38faac1c557167fe,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec71de3a556c73);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xa01a01a019f8f785,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbff2a01a01a01a01);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x111111111111107f,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8111111111111);
        __multf3(pcVar3,pcVar4);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5555555555555555,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbffc555555555555);
        __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.lo,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar6.hi);
        local_58 = __addtf3(param_1,in_x1);
      }
    }
    else {
      uVar2 = rem_pio2l__func_39((longdouble *)local_90,(longdouble (*) [2])&local_80);
      uVar2 = uVar2 & 3;
      if (uVar2 < 2) {
        if (uVar2 == 0) {
          sinq((longdouble *)&local_58,&local_80,local_70,iStack_68);
        }
        else {
          cosq((longdouble *)&local_58,&local_80,local_70);
        }
      }
      else {
        if (uVar2 == 2) {
          sinq((longdouble *)&local_58,&local_80,local_70,iStack_68);
        }
        else {
          cosq((longdouble *)&local_58,&local_80,local_70);
        }
        local_58.hi = local_58.hi ^ 0x8000000000000000;
      }
    }
  }
  return local_58;
}

