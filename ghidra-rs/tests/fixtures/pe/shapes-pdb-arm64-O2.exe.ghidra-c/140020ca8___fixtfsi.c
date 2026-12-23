
int __fixtfsi(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  ulonglong in_x1;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar3 = (ushort)(in_x1 >> 0x30);
  if ((uVar3 & 0x7fff) < 0x3fff) {
    return 0;
  }
  if ((uVar3 & 0x7fff) - 0x401e < 0xffffffe1) {
    return (uint)((longlong)in_x1 >> 0x3f) ^ 0x7fffffff;
  }
  uVar4 = in_x1 & 0xffffffffffff | 0x1000000000000;
  uVar2 = 0x6f - uVar3;
  uVar5 = (ulonglong)(uVar2 & 0x7f);
  uVar1 = (uint)(uVar4 >> (uVar5 & 0x3f));
  if ((uVar2 & 0x40) == 0) {
    uVar1 = (uint)((uVar4 << 1) << ((ulonglong)(uVar3 - 0x70) & 0x3f)) |
            (uint)((ulonglong)param_1 >> (uVar5 & 0x3f));
  }
  uVar2 = -uVar1;
  if (-1 < (longlong)in_x1) {
    uVar2 = uVar1;
  }
  return uVar2;
}

