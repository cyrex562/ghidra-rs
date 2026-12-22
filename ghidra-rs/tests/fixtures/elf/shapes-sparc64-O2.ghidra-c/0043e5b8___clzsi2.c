
/* WARNING: Removing unreachable block (ram,0x0043e5b8) */
/* WARNING: Removing unreachable block (ram,0x0043e62c) */

longlong __clzsi2(ulonglong param_1)

{
  int iVar1;
  ulonglong uVar2;
  int iVar3;
  ulonglong uVar4;
  int iVar5;
  
  iVar5 = 0x10;
  uVar4 = (param_1 & 0xffffffff) >> 0x10;
  if ((int)((param_1 & 0xffffffff) >> 0x10) == 0) {
    iVar5 = 0x20;
    uVar4 = param_1;
  }
  uVar2 = (uVar4 & 0xffffffff) >> 8;
  iVar1 = iVar5 + -8;
  if ((int)((uVar4 & 0xffffffff) >> 8) == 0) {
    uVar2 = uVar4;
    iVar1 = iVar5;
  }
  uVar4 = (uVar2 & 0xffffffff) >> 4;
  iVar5 = iVar1 + -4;
  if ((int)uVar4 == 0) {
    uVar4 = uVar2;
    iVar5 = iVar1;
  }
  uVar2 = (uVar4 & 0xffffffff) >> 2;
  iVar1 = iVar5 + -2;
  if ((int)uVar2 == 0) {
    uVar2 = uVar4;
    iVar1 = iVar5;
  }
  iVar5 = (int)((uVar2 & 0xffffffff) >> 1);
  iVar3 = (int)uVar2;
  if (iVar5 != 0) {
    iVar3 = iVar5;
  }
  return (longlong)(int)((iVar1 - (uint)(iVar5 != 0)) - iVar3);
}

