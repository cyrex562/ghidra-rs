
compiler_rt_f128__struct_0_Abi__struct_1
__powitf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,int param_2)

{
  uint uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  uint in_w2;
  ulong64 *puVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  ulong64 uStack_50;
  ulong64 local_48;
  
  pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(ulonglong)(uint)param_2;
  puVar3 = &uStack_50;
  cVar4 = (compiler_rt_f128__struct_0_Abi__struct_1)(ZEXT816(0x3fff000000000000) << 0x40);
  uVar1 = in_w2;
  cVar5 = (compiler_rt_f128__struct_0_Abi__struct_1)(ZEXT816(0x3fff000000000000) << 0x40);
  while( true ) {
    if ((uVar1 & 1) != 0) {
      cVar4 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi);
    }
    if (uVar1 + 1 < 3) break;
    uVar1 = (int)uVar1 / 2;
    cVar5 = __multf3(param_1,pcVar2);
    pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.hi;
    param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar5.lo;
    cVar5 = cVar4;
  }
  if ((int)in_w2 < 0) {
    cVar4 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
  }
  else {
    puVar3 = &local_48;
  }
  *puVar3 = cVar4.hi;
  return cVar4;
}

