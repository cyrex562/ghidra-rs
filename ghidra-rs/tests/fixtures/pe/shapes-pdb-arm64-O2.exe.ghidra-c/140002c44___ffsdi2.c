
int __ffsdi2(long64 param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  bool bVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  iVar4 = 0;
  if (param_1 != 0) {
    uVar5 = 0x21;
    uVar2 = (ulonglong)param_1 >> 0x20;
    if ((param_1 & 0xffffffffU) != 0) {
      uVar5 = 1;
      uVar2 = param_1;
    }
    bVar3 = (uVar2 & 0xffff) != 0;
    uVar1 = uVar2 >> 0x10;
    if (bVar3) {
      uVar1 = uVar2;
    }
    uVar6 = uVar5 | 0x10;
    if (bVar3) {
      uVar6 = uVar5;
    }
    uVar5 = uVar6 | 8;
    uVar2 = uVar1 >> 8;
    if ((uVar1 & 0xff) != 0) {
      uVar5 = uVar6;
      uVar2 = uVar1;
    }
    uVar1 = uVar2 >> 4;
    uVar6 = uVar5 | 4;
    if ((uVar2 & 0xf) != 0) {
      uVar1 = uVar2;
      uVar6 = uVar5;
    }
    bVar3 = (uVar1 & 3) != 0;
    uVar2 = uVar1 >> 2;
    if (bVar3) {
      uVar2 = uVar1;
    }
    uVar5 = uVar6 + 2;
    if (bVar3) {
      uVar5 = uVar6;
    }
    uVar6 = ~(uint)uVar2 & 1;
    iVar4 = ((uVar6 + uVar5) - ((uint)(uVar2 >> uVar6) & 1)) + 1;
  }
  return iVar4;
}

