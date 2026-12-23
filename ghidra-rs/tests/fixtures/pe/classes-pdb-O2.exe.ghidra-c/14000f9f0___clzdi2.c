
int __cdecl __clzdi2(long64 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar4 = (ulonglong)param_1 >> 0x20;
  uVar3 = uVar4;
  if (uVar4 == 0) {
    uVar3 = param_1;
  }
  uVar1 = (uint)(uVar4 == 0) * 0x20;
  uVar4 = uVar3 >> 0x10;
  uVar2 = uVar1 | 0x10;
  if (uVar3 >> 0x10 == 0) {
    uVar4 = uVar3;
    uVar2 = uVar1 + 0x20;
  }
  uVar3 = uVar4 >> 8;
  uVar1 = uVar2 - 8;
  if (uVar4 >> 8 == 0) {
    uVar3 = uVar4;
    uVar1 = uVar2;
  }
  uVar2 = uVar1 - 4;
  uVar4 = uVar3 >> 4;
  if (uVar3 >> 4 == 0) {
    uVar2 = uVar1;
    uVar4 = uVar3;
  }
  uVar1 = uVar2 - 2;
  uVar3 = uVar4 >> 2;
  if (uVar4 >> 2 == 0) {
    uVar1 = uVar2;
    uVar3 = uVar4;
  }
  uVar5 = uVar3 >> 1;
  uVar4 = uVar5;
  if (uVar5 == 0) {
    uVar4 = uVar3;
  }
  return (uVar1 - (uVar5 != 0)) - (int)uVar4;
}

