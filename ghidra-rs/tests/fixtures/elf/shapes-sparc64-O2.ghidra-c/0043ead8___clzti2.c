
/* WARNING: Removing unreachable block (ram,0x0043ead8) */
/* WARNING: Removing unreachable block (ram,0x0043ebd0) */

longlong __clzti2(ulonglong param_1,ulonglong param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  lVar4 = 0x40;
  if (param_1 == 0) {
    lVar4 = 0x80;
    param_1 = param_2;
  }
  uVar3 = param_1 >> 0x20;
  lVar1 = lVar4 + -0x20;
  if (param_1 >> 0x20 == 0) {
    uVar3 = param_1;
    lVar1 = lVar4;
  }
  uVar2 = uVar3 >> 0x10;
  lVar4 = lVar1 + -0x10;
  if (uVar3 >> 0x10 == 0) {
    uVar2 = uVar3;
    lVar4 = lVar1;
  }
  uVar3 = uVar2 >> 8;
  lVar1 = lVar4 + -8;
  if (uVar2 >> 8 == 0) {
    uVar3 = uVar2;
    lVar1 = lVar4;
  }
  uVar2 = uVar3 >> 4;
  lVar4 = lVar1 + -4;
  if (uVar3 >> 4 == 0) {
    uVar2 = uVar3;
    lVar4 = lVar1;
  }
  uVar3 = uVar2 >> 2;
  lVar1 = lVar4 + -2;
  if (uVar2 >> 2 == 0) {
    uVar3 = uVar2;
    lVar1 = lVar4;
  }
  uVar2 = uVar3 >> 1;
  if (uVar2 != 0) {
    uVar3 = uVar2;
  }
  return (lVar1 - (ulonglong)(uVar2 != 0)) - uVar3;
}

