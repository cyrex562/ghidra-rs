
/* WARNING: Removing unreachable block (ram,0x0023b8a4) */
/* WARNING: Removing unreachable block (ram,0x0023b938) */
/* WARNING: Removing unreachable block (ram,0x0023b948) */

longlong __ffsdi2(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar6 = 1;
  uVar1 = param_1;
  if ((param_1 & 0xffffffff) == 0) {
    uVar1 = param_1 >> 0x20;
  }
  uVar2 = uVar1;
  if ((uVar1 & 0xffff) == 0) {
    uVar2 = uVar1 >> 0x10;
  }
  uVar3 = uVar2;
  if ((uVar2 & 0xff) == 0) {
    uVar3 = uVar2 >> 8;
  }
  uVar4 = uVar3;
  if ((uVar3 & 0xf) == 0) {
    uVar4 = uVar3 >> 4;
  }
  uVar5 = uVar4;
  if ((uVar4 & 3) == 0) {
    uVar5 = uVar4 >> 2;
  }
  if ((param_1 & 0xffffffff) == 0) {
    uVar6 = 0x21;
  }
  if ((uVar1 & 0xffff) == 0) {
    uVar6 = uVar6 | 0x10;
  }
  if ((uVar2 & 0xff) == 0) {
    uVar6 = uVar6 | 8;
  }
  if ((uVar3 & 0xf) == 0) {
    uVar6 = uVar6 | 4;
  }
  if ((uVar4 & 3) == 0) {
    uVar6 = uVar6 + 2;
  }
  return (longlong)
         (int)((((int)(~uVar5 & 1) + uVar6) - ((uint)(uVar5 >> (sbyte)(~uVar5 & 1)) & 1)) + 1);
}

