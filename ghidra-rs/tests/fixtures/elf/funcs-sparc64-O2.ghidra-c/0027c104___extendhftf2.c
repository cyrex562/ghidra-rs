
/* WARNING: Removing unreachable block (ram,0x0027c1b4) */
/* WARNING: Removing unreachable block (ram,0x0027c104) */
/* WARNING: Removing unreachable block (ram,0x0027c198) */

ulonglong __extendhftf2(undefined8 local_res7ef,ulonglong param_2)

{
  uint uVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar4 = param_2 & 0xffffffff00007fff;
  uVar1 = (uint)uVar4;
  if ((uVar1 - 0x400 & 0xffff) < 0x7800) {
    uVar3 = 0;
    uVar4 = (uVar4 << 0x26) + 0x3ff0000000000000;
  }
  else {
    if (uVar1 < 0x7c00) {
      if (uVar1 == 0) {
        uVar4 = 0;
        uVar3 = 0;
        goto LAB_0027c1ec;
      }
      lVar2 = 0;
      __clzdi2();
      uVar5 = lVar2 + 0x1bU & 0x1f;
      uVar3 = param_2 & 0x7fff;
      uVar4 = 0;
      __ashlti3(0,uVar3,uVar5 + 0x66);
      uVar4 = uVar4 ^ 0x1000000000000;
      uVar5 = 0x3ff1 - uVar5 << 0x30;
    }
    else {
      uVar3 = 0;
      uVar4 = uVar4 << 0x26;
      uVar5 = 0x7fff000000000000;
    }
    uVar4 = uVar4 | uVar5;
  }
LAB_0027c1ec:
  *(ulonglong *)((ulonglong)&local_res7ef | 8) = uVar3;
  return uVar4 | (param_2 & 0x8000) << 0x30;
}

