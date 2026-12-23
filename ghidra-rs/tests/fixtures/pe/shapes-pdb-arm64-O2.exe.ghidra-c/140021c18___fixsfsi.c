
int __fixsfsi(float param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar3 < 0x7f) {
    return 0;
  }
  if (uVar3 - 0x9e < 0xffffffe1) {
    return (int)param_1 >> 0x1f ^ 0x7fffffff;
  }
  uVar1 = (uint)param_1 & 0x7fffff | 0x800000;
  uVar2 = uVar1 >> (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f);
  if (0x95 < uVar3) {
    uVar2 = uVar1 << (ulonglong)(((uint)param_1 >> 0x17) + 10 & 0x1f);
  }
  uVar3 = -uVar2;
  if (-1 < (int)param_1) {
    uVar3 = uVar2;
  }
  return uVar3;
}

