
int __ctzsi2(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0x20;
  }
  uVar5 = 0x11;
  uVar2 = (uint)param_1 >> 0x10;
  if ((param_1 & 0xffffU) != 0) {
    uVar5 = 1;
    uVar2 = param_1;
  }
  bVar4 = (uVar2 & 0xff) != 0;
  uVar1 = uVar2 >> 8;
  if (bVar4) {
    uVar1 = uVar2;
  }
  uVar2 = uVar5 | 8;
  if (bVar4) {
    uVar2 = uVar5;
  }
  uVar5 = uVar2 | 4;
  uVar3 = uVar1 >> 4;
  if ((uVar1 & 0xf) != 0) {
    uVar5 = uVar2;
    uVar3 = uVar1;
  }
  bVar4 = (uVar3 & 3) != 0;
  uVar2 = uVar3 >> 2;
  if (bVar4) {
    uVar2 = uVar3;
  }
  uVar1 = (uVar2 ^ 0xffffffff) & 1;
  uVar3 = uVar5 | 2;
  if (bVar4) {
    uVar3 = uVar5;
  }
  return (uVar1 + uVar3) - (uVar2 >> (ulonglong)uVar1 & 1);
}

