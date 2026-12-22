
/* WARNING: Removing unreachable block (ram,0x0043ebd8) */
/* WARNING: Removing unreachable block (ram,0x0043ec48) */

longlong __clzdi2(ulonglong param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  lVar4 = 0x20;
  uVar3 = param_1 >> 0x20;
  if (param_1 >> 0x20 == 0) {
    lVar4 = 0x40;
    uVar3 = param_1;
  }
  uVar2 = uVar3 >> 0x10;
  lVar1 = lVar4 + -0x10;
  if (uVar3 >> 0x10 == 0) {
    uVar2 = uVar3;
    lVar1 = lVar4;
  }
  uVar3 = uVar2 >> 8;
  lVar4 = lVar1 + -8;
  if (uVar2 >> 8 == 0) {
    uVar3 = uVar2;
    lVar4 = lVar1;
  }
  uVar2 = uVar3 >> 4;
  lVar1 = lVar4 + -4;
  if (uVar3 >> 4 == 0) {
    uVar2 = uVar3;
    lVar1 = lVar4;
  }
  uVar3 = uVar2 >> 2;
  lVar4 = lVar1 + -2;
  if (uVar2 >> 2 == 0) {
    uVar3 = uVar2;
    lVar4 = lVar1;
  }
  uVar2 = uVar3 >> 1;
  if (uVar2 != 0) {
    uVar3 = uVar2;
  }
  return (lVar4 - (ulonglong)(uVar2 != 0)) - uVar3;
}

