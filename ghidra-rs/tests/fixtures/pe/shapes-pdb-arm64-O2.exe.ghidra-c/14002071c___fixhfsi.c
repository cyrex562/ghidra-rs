
int __fixhfsi(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  
  uVar3 = (ushort)param_1 >> 10 & 0x1f;
  if (uVar3 < 0xf) {
    return 0;
  }
  if (uVar3 == 0x1f) {
    return (int)(short)param_1 >> 0xf ^ 0x7fffffff;
  }
  uVar1 = (ushort)param_1 & 0x3ff | 0x400;
  uVar2 = uVar1 >> (ulonglong)(9 - ((ushort)param_1 >> 10) & 0xf);
  if (0x18 < uVar3) {
    uVar2 = uVar1 << (ulonglong)(((ushort)param_1 >> 10) + 7 & 0x1f);
  }
  uVar1 = -uVar2;
  if (-1 < (short)param_1) {
    uVar1 = uVar2;
  }
  return uVar1;
}

