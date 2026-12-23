
int __ctzdi2(long64 param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0x40;
  }
  uVar4 = 0x21;
  uVar2 = (ulonglong)param_1 >> 0x20;
  if ((param_1 & 0xffffffffU) != 0) {
    uVar4 = 1;
    uVar2 = param_1;
  }
  bVar3 = (uVar2 & 0xffff) != 0;
  uVar1 = uVar2 >> 0x10;
  if (bVar3) {
    uVar1 = uVar2;
  }
  uVar5 = uVar4 | 0x10;
  if (bVar3) {
    uVar5 = uVar4;
  }
  uVar4 = uVar5 | 8;
  uVar2 = uVar1 >> 8;
  if ((uVar1 & 0xff) != 0) {
    uVar4 = uVar5;
    uVar2 = uVar1;
  }
  uVar1 = uVar2 >> 4;
  uVar5 = uVar4 | 4;
  if ((uVar2 & 0xf) != 0) {
    uVar1 = uVar2;
    uVar5 = uVar4;
  }
  bVar3 = (uVar1 & 3) != 0;
  uVar2 = uVar1 >> 2;
  if (bVar3) {
    uVar2 = uVar1;
  }
  uVar4 = uVar5 + 2;
  if (bVar3) {
    uVar4 = uVar5;
  }
  uVar5 = ~(uint)uVar2 & 1;
  return (uVar5 + uVar4) - ((uint)(uVar2 >> uVar5) & 1);
}

