
undefined1 sinq(longdouble *param_1,longdouble *param_2,longdouble *param_3,int param_4)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  int in_w4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  
  cVar5 = __multf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2,
                   *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8));
  pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi;
  pcVar1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
  cVar5 = __multf3(pcVar1,pcVar3);
  pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi;
  pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xd000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfb476190e2627fc);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xe000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fbd71b8ee2094ba);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfc62f49b46796fe);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9d8ab423f5c47870,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fce952c77030a96);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xdc97972aded68d8d,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfd6ae7f3e733b81);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x97c5c00cfa3d6509,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fde6124613a86d0);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x38fe73426974ae93,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe5ae64567f544e);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x38faac1c557167fe,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec71de3a556c73);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xa01a01a019f8f785,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbff2a01a01a01a01);
  __multf3(pcVar1,pcVar3);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x111111111111107f,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8111111111111);
  if (in_w4 == 0) {
    __multf3(pcVar1,pcVar3);
    __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5555555555555555,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbffc555555555555);
    __multf3(pcVar2,pcVar4);
    cVar5 = __addtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2,
                     *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8));
  }
  else {
    cVar5 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe000000000000);
    __multf3(pcVar2,pcVar4);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    cVar5 = __multf3(pcVar1,pcVar3);
    cVar5 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    __multf3(pcVar2,pcVar4);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    cVar5 = __subtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2,
                     *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8));
  }
  *param_1 = (longdouble)cVar5;
  return (char)cVar5.lo;
}

