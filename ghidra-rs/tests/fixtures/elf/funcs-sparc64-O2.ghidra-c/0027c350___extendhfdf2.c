
/* WARNING: Removing unreachable block (ram,0x0027c350) */
/* WARNING: Removing unreachable block (ram,0x0027c3dc) */

ulonglong __extendhfdf2(ulonglong param_1)

{
  uint uVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar3 = param_1 & 0xffffffff00007fff;
  uVar1 = (uint)uVar3;
  if ((uVar1 - 0x400 & 0xffff) < 0x7800) {
    uVar3 = (uVar3 << 0x2a) + 0x3f00000000000000;
  }
  else {
    if (uVar1 < 0x7c00) {
      if (uVar1 == 0) {
        uVar3 = 0;
        goto LAB_0027c424;
      }
      lVar2 = 0;
      __clzdi2();
      uVar4 = lVar2 + 0x1bU & 0x1f;
      uVar3 = (param_1 & 0x7fff) << ((char)uVar4 + 0x2aU & 0x3f) ^ 0x10000000000000;
      uVar4 = 0x3f1 - uVar4 << 0x34;
    }
    else {
      uVar3 = uVar3 << 0x2a;
      uVar4 = 0x7ff0000000000000;
    }
    uVar3 = uVar3 | uVar4;
  }
LAB_0027c424:
  return uVar3 | (param_1 & 0x8000) << 0x30;
}

