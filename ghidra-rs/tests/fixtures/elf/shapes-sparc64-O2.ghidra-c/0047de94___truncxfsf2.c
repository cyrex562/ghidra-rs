
/* WARNING: Removing unreachable block (ram,0x0047de94) */
/* WARNING: Removing unreachable block (ram,0x0047e034) */

ulonglong __truncxfsf2(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  byte bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar1 = (uint)param_2 & 0x7fff;
  uVar3 = param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3f81 & 0xffff) < (uVar1 - 0x407f & 0xffff)) {
    uVar4 = param_2 << 0x17 | uVar3 >> 0x28;
    if ((param_1 & 0xffffffffff) < 0x8000000001) {
      uVar4 = uVar4 + 0x40000000;
      if ((param_1 & 0xffffffffff) == 0x8000000000) {
        uVar4 = uVar4 + (uVar3 >> 0x28 & 1);
      }
    }
    else {
      uVar4 = uVar4 + 0x40000001;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar3 != 0)) {
    uVar4 = param_1 >> 0x28 | 0x7fc00000;
  }
  else if (uVar1 < 0x407f) {
    uVar4 = 0;
    if (0x3f40 < uVar1) {
      bVar2 = -(char)param_2 & 0x3f;
      uVar4 = uVar3 >> bVar2;
      uVar3 = uVar4 & 0xffffffffff | (ulonglong)(uVar3 << bVar2 != 0);
      uVar4 = uVar4 >> 0x28;
      if (uVar3 < 0x8000000001) {
        if (uVar3 == 0x8000000000) {
          uVar4 = (uVar4 & 1) + uVar4;
        }
      }
      else {
        uVar4 = uVar4 + 1;
      }
    }
  }
  else {
    uVar4 = 0x7f800000;
  }
  return uVar4 | (param_2 & 0x8000) << 0x10;
}

