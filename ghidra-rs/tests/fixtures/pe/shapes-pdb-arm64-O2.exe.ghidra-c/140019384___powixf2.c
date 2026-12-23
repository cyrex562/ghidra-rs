
compiler_rt_f80__struct_2_Abi __powixf2(compiler_rt_f80__struct_2_Abi *param_1,int param_2)

{
  uint uVar1;
  uint in_w2;
  ulonglong *puVar2;
  compiler_rt_f80__struct_2_Abi *pcVar3;
  compiler_rt_f80__struct_2_Abi cVar4;
  compiler_rt_f80__struct_2_Abi cVar5;
  ulonglong uStack_50;
  ulonglong local_48;
  
  puVar2 = &uStack_50;
  pcVar3 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)(uint)param_2 & 0xffff);
  cVar4._8_8_ = 0x3fff;
  cVar4.mantissa = 0x8000000000000000;
  uVar1 = in_w2;
  while( true ) {
    if ((uVar1 & 1) != 0) {
      cVar4 = __mulxf3((compiler_rt_f80__struct_2_Abi *)cVar4.mantissa,cVar4._8_8_);
    }
    if (uVar1 + 1 < 3) break;
    uVar1 = (int)uVar1 / 2;
    cVar5 = __mulxf3(param_1,pcVar3);
    pcVar3 = cVar5._8_8_;
    param_1 = (compiler_rt_f80__struct_2_Abi *)cVar5.mantissa;
  }
  if ((int)in_w2 < 0) {
    cVar4 = __divxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                     (compiler_rt_f80__struct_2_Abi *)0x3fff);
  }
  else {
    puVar2 = &local_48;
  }
  cVar5._8_8_ = cVar4._8_8_ & 0xffff;
  *puVar2 = cVar4._8_8_;
  cVar5.mantissa = cVar4.mantissa;
  return cVar5;
}

