
int __cdecl __clzti2(ulong128 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  int iVar3;
  ulonglong uVar4;
  int iVar5;
  
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  iVar5 = 0x40;
  if (uVar1 == 0) {
    iVar5 = 0x80;
  }
  if (uVar1 == 0) {
    uVar1 = (ulonglong)*param_1;
  }
  uVar2 = uVar1 >> 0x20;
  iVar3 = iVar5 + -0x20;
  if (uVar1 >> 0x20 == 0) {
    uVar2 = uVar1;
    iVar3 = iVar5;
  }
  uVar1 = uVar2 >> 0x10;
  iVar5 = iVar3 + -0x10;
  if (uVar2 >> 0x10 == 0) {
    uVar1 = uVar2;
    iVar5 = iVar3;
  }
  uVar2 = uVar1 >> 8;
  iVar3 = iVar5 + -8;
  if (uVar1 >> 8 == 0) {
    uVar2 = uVar1;
    iVar3 = iVar5;
  }
  uVar1 = uVar2 >> 4;
  iVar5 = iVar3 + -4;
  if (uVar2 >> 4 == 0) {
    uVar1 = uVar2;
    iVar5 = iVar3;
  }
  iVar3 = iVar5 + -2;
  uVar2 = uVar1 >> 2;
  if (uVar1 >> 2 == 0) {
    iVar3 = iVar5;
    uVar2 = uVar1;
  }
  uVar4 = uVar2 >> 1;
  uVar1 = uVar4;
  if (uVar4 == 0) {
    uVar1 = uVar2;
  }
  return (iVar3 - (uint)(uVar4 != 0)) - (int)uVar1;
}

