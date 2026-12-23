
int __ffssi2(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  
  iVar5 = 0;
  if (param_1 != 0) {
    uVar6 = 0x11;
    uVar1 = (uint)param_1 >> 0x10;
    if ((param_1 & 0xffffU) != 0) {
      uVar6 = 1;
      uVar1 = param_1;
    }
    bVar4 = (uVar1 & 0xff) != 0;
    uVar2 = uVar1 >> 8;
    if (bVar4) {
      uVar2 = uVar1;
    }
    uVar1 = uVar6 | 8;
    if (bVar4) {
      uVar1 = uVar6;
    }
    uVar6 = uVar1 | 4;
    uVar3 = uVar2 >> 4;
    if ((uVar2 & 0xf) != 0) {
      uVar6 = uVar1;
      uVar3 = uVar2;
    }
    bVar4 = (uVar3 & 3) != 0;
    uVar1 = uVar3 >> 2;
    if (bVar4) {
      uVar1 = uVar3;
    }
    uVar2 = uVar6 | 2;
    if (bVar4) {
      uVar2 = uVar6;
    }
    iVar5 = (uVar2 - (uVar1 | 0xfffffffe)) - (uVar1 >> (ulonglong)((uVar1 ^ 0xffffffff) & 1) & 1);
  }
  return iVar5;
}

