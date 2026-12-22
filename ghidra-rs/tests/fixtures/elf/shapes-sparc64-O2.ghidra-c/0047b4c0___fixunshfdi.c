
/* WARNING: Removing unreachable block (ram,0x0047b4c0) */
/* WARNING: Removing unreachable block (ram,0x0047b530) */
/* WARNING: Removing unreachable block (ram,0x0047b548) */
/* WARNING: Removing unreachable block (ram,0x0047b504) */

ulonglong __fixunshfdi(ulonglong param_1)

{
  char cVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar2 = 0;
  if (-1 < (int)(param_1 << 0x10) >> 0x10) {
    uVar3 = (param_1 & 0xfc00) >> 10;
    uVar4 = (uint)uVar3 & 0x1f;
    if (0xe < uVar4) {
      if (uVar4 == 0x1f) {
        return 0xffffffffffffffff;
      }
      uVar2 = param_1 & 0x3ff | 0x400;
      cVar1 = (char)uVar3;
      if (uVar4 < 0x19) {
        return uVar2 >> (9U - cVar1 & 0xf) & 0xffffffff;
      }
      uVar2 = uVar2 << (cVar1 + 0x27U & 0x3f);
    }
  }
  return uVar2;
}

