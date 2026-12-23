
compiler_rt_f80__struct_2_Abi __trunctfxf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong in_x1;
  ushort uVar4;
  ushort uVar5;
  compiler_rt_f80__struct_2_Abi cVar6;
  
  uVar3 = ~(in_x1 & 0x7fffffffffffffff);
  uVar2 = (ulonglong)param_1 >> 0x31 | in_x1 << 0xf | 0x8000000000000000;
  if (uVar3 < 0x8001000000000000 &&
      !CARRY8(uVar3 + 0x7fff000000000000,
              (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
    uVar4 = 0x7fff;
    uVar3 = uVar2;
    goto LAB_14002218c;
  }
  uVar4 = (ushort)((in_x1 & 0x7fffffffffffffff) >> 0x30);
  if (((ulonglong)param_1 & 0x1ffffffffffff) < 0x1000000000001) {
    if (((ulonglong)param_1 & 0x1ffffffffffff) == 0x1000000000000) {
      uVar3 = (ulonglong)param_1 >> 0x31 & 1;
      bVar1 = CARRY8(uVar2,uVar3);
      uVar2 = uVar2 + uVar3;
      goto LAB_140022170;
    }
  }
  else {
    bVar1 = 0xfffffffffffffffe < uVar2;
    uVar2 = uVar2 + 1;
LAB_140022170:
    if (bVar1) {
      uVar4 = uVar4 + 1;
    }
    uVar3 = 0x8000000000000000;
    if (!bVar1) {
      uVar3 = 0;
    }
    uVar2 = uVar3 | uVar2;
  }
  uVar3 = uVar2 & 0x7fffffffffffffff;
  if (uVar4 != 0) {
    uVar3 = uVar2;
  }
LAB_14002218c:
  uVar5 = 0;
  if (0x7fffffffffffffff < in_x1) {
    uVar5 = 0x8000;
  }
  cVar6.exponent = uVar4 | uVar5;
  cVar6.mantissa = uVar3;
  cVar6._10_6_ = 0;
  return cVar6;
}

