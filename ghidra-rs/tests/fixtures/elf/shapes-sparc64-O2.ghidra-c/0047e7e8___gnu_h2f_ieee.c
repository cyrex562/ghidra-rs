
/* WARNING: Removing unreachable block (ram,0x0047e7e8) */
/* WARNING: Removing unreachable block (ram,0x0047e84c) */

ulonglong __gnu_h2f_ieee(ulonglong param_1)

{
  uint uVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar3 = param_1 & 0xffffffff00007fff;
  uVar1 = (uint)uVar3;
  if ((uVar1 - 0x400 & 0xffff) < 0x7800) {
    uVar3 = uVar3 * 0x2000 + 0x38000000;
  }
  else {
    if (uVar1 < 0x7c00) {
      if (uVar1 == 0) {
        uVar3 = 0;
        goto LAB_0047e87c;
      }
      lVar2 = 0;
      __clzdi2();
      uVar4 = lVar2 + 0x1bU & 0x1f;
      uVar3 = uVar3 << ((char)uVar4 + 0xdU & 0x1f) ^ 0x800000;
      uVar4 = uVar4 * -0x800000 + 0x38800000;
    }
    else {
      uVar3 = uVar3 << 0xd;
      uVar4 = 0x7f800000;
    }
    uVar3 = uVar3 | uVar4;
  }
LAB_0047e87c:
  return uVar3 | (param_1 & 0x8000) << 0x10;
}

