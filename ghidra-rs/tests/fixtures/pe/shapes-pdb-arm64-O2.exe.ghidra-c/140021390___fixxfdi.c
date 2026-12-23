
long64 __fixxfdi(compiler_rt_f80__struct_2_Abi *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  ushort in_w1;
  
  if ((in_w1 & 0x7fff) < 0x3fff) {
    return 0;
  }
  uVar3 = (uint)(short)in_w1;
  if (0x403d < (in_w1 & 0x7fff)) {
    return (longlong)((ulonglong)uVar3 << 0x20) >> 0x2f ^ 0x7fffffffffffffff;
  }
  uVar2 = 0;
  if ((0x3e - uVar3 & 0x40) == 0) {
    uVar2 = (ulonglong)param_1 >> ((ulonglong)(0x3e - uVar3 & 0x7f) & 0x3f);
  }
  uVar1 = -uVar2;
  if (-1 < (int)uVar3) {
    uVar1 = uVar2;
  }
  return uVar1;
}

