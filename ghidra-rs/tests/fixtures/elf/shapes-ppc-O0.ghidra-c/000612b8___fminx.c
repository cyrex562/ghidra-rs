
compiler_rt_f80__struct_2_Abi *
__fminx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x,
       compiler_rt_f80__struct_2_Abi *y)

{
  ushort uVar1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_comparef_Order cVar3;
  compiler_rt_f80__struct_2_Abi **ppcVar4;
  compiler_rt_f80__struct_2_Abi *in__r6;
  ushort in__r7;
  compiler_rt_f80__struct_2_Abi *in_stack_00000018;
  compiler_rt_f80__struct_2_Abi *in_stack_0000001c;
  ushort in_stack_00000022;
  compiler_rt_f80__struct_2_Abi *local_40 [4];
  compiler_rt_f80__struct_2_Abi *local_30 [12];
  
  local_40[0] = y;
  cVar3 = __cmpxf2(y,in__r6);
  if (cVar3 == eq) {
    cVar3 = __cmpxf2(in_stack_00000018,in_stack_0000001c);
    if (cVar3 == eq) {
      cVar3 = (compiler_rt_comparef_Order)(short)in__r7;
      if (-1 < (short)(in_stack_00000022 ^ in__r7)) {
        cVar3 = __cmpxf2(y,in__r6);
      }
      if (lt < cVar3) goto LAB_00061340;
    }
    ppcVar4 = local_40;
  }
  else {
LAB_00061340:
    ppcVar4 = local_30;
  }
  pcVar2 = *ppcVar4;
  uVar1 = *(ushort *)(ppcVar4 + 2);
  *(compiler_rt_f80__struct_2_Abi **)((int)&__return_storage_ptr__->mantissa + 4) = ppcVar4[1];
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = pcVar2;
  __return_storage_ptr__->exponent = uVar1;
  return (compiler_rt_f80__struct_2_Abi *)(uint)uVar1;
}

