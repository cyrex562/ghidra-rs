
int FUN_180002958(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  bool bVar6;
  uint uVar7;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar2 = param_2;
  uVar4 = 0;
  if (param_1 != 0) {
    uVar2 = param_1;
    uVar4 = param_2;
  }
  uVar7 = 0x41;
  if (param_1 != 0) {
    uVar7 = 1;
  }
  bVar6 = (int)uVar2 != 0;
  uVar3 = uVar2 >> 0x20 | uVar4 << 0x20;
  uVar5 = uVar4 >> 0x20;
  if (bVar6) {
    uVar3 = uVar2;
    uVar5 = uVar4;
  }
  uVar1 = uVar7 | 0x20;
  if (bVar6) {
    uVar1 = uVar7;
  }
  uVar7 = uVar1 | 0x10;
  uVar2 = uVar3 >> 0x10 | uVar5 << 0x30;
  uVar4 = uVar5 >> 0x10;
  if ((uVar3 & 0xffff) != 0) {
    uVar7 = uVar1;
    uVar2 = uVar3;
    uVar4 = uVar5;
  }
  uVar1 = uVar7 | 8;
  uVar3 = uVar2 >> 8 | uVar4 << 0x38;
  uVar5 = uVar4 >> 8;
  if ((uVar2 & 0xff) != 0) {
    uVar1 = uVar7;
    uVar3 = uVar2;
    uVar5 = uVar4;
  }
  uVar7 = uVar1 + 4;
  uVar2 = uVar3 >> 4 | uVar5 << 0x3c;
  uVar4 = uVar5 >> 4;
  if ((uVar3 & 0xf) != 0) {
    uVar7 = uVar1;
    uVar2 = uVar3;
    uVar4 = uVar5;
  }
  uVar4 = uVar2 >> 2 | uVar4 << 0x3e;
  uVar1 = uVar7 + 2;
  if ((uVar2 & 3) != 0) {
    uVar4 = uVar2;
    uVar1 = uVar7;
  }
  uVar7 = ~(uint)uVar4 & 1;
  return ((uVar7 + uVar1) - ((uint)(uVar4 >> uVar7) & 1)) + 1;
}

