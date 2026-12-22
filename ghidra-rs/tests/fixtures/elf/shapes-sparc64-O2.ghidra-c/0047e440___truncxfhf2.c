
/* WARNING: Removing unreachable block (ram,0x0047e440) */
/* WARNING: Removing unreachable block (ram,0x0047e5e4) */
/* WARNING: Removing unreachable block (ram,0x0047e5c0) */
/* WARNING: Removing unreachable block (ram,0x0047e610) */
/* WARNING: Removing unreachable block (ram,0x0047e4ec) */
/* WARNING: Removing unreachable block (ram,0x0047e528) */

ulonglong __truncxfhf2(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte bVar4;
  
  uVar1 = (uint)param_2 & 0x7fff;
  uVar2 = param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3ff1 & 0xffff) < (uVar1 - 0x400f & 0xffff)) {
    uVar3 = param_2 << 10 | uVar2 >> 0x35;
    if ((param_1 & 0x1fffffffffffff) < 0x10000000000001) {
      uVar3 = uVar3 + 0x4000;
      if ((param_1 & 0x1fffffffffffff) == 0x10000000000000) {
        return uVar3 + (uVar2 >> 0x35 & 1) | param_2 & 0xffff8000;
      }
    }
    else {
      uVar3 = uVar3 + 0x4001;
    }
  }
  else {
    uVar3 = 0x7c00;
    if ((uVar1 == 0x7fff) && (uVar2 != 0)) {
      return param_1 >> 0x35 | 0x7e00 | param_2 & 0xffff8000;
    }
    if ((uVar1 < 0x400f) && (uVar3 = 0, 0x3fb0 < uVar1)) {
      bVar4 = 0x30U - (char)param_2 & 0x3f;
      uVar3 = uVar2 >> bVar4;
      uVar2 = uVar3 & 0x1fffffffffffff | (ulonglong)(uVar2 << bVar4 != 0);
      uVar3 = uVar3 >> 0x35;
      if (0x10000000000000 < uVar2) {
        return uVar3 + 1 | param_2 & 0xffff8000;
      }
      if (uVar2 == 0x10000000000000) {
        return (uVar3 & 1) + uVar3 | param_2 & 0xffff8000;
      }
    }
  }
  return uVar3 | param_2 & 0xffff8000;
}

