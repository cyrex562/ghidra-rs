
undefined1 cosq(longdouble *param_1,longdouble *param_2,longdouble *param_3)

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  
  cVar3 = __multf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2,
                   *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8));
  pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar3.hi;
  pcVar1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar3.lo;
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfb90ce20cd868a2);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fc1e542b8a108c0);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfca6827863b100e);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xdda73725a8cb76c2,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fd2ae7f3e733b48);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc2a38fc44bbc8df5,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfda93974a8c07c9);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7b51b5f62ea9599a,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe21eed8eff8d89);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc72eef94869cac2a,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe927e4fb7789f5);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xa01a019fffc4b13d,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fefa01a01a01a01);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x6c16c16c16bf5c98,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbff56c16c16c16c1);
  __multf3(pcVar1,pcVar2);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5555555555555548,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffa555555555555);
  __multf3(pcVar1,pcVar2);
  __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe000000000000);
  cVar3 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
  cVar4 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
  cVar4 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.hi);
  cVar5 = __multf3(pcVar1,pcVar2);
  __multf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2,
           *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8));
  __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.lo,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar4.hi);
  cVar3 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar3.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar3.hi);
  *param_1 = (longdouble)cVar3;
  return (char)cVar3.lo;
}

