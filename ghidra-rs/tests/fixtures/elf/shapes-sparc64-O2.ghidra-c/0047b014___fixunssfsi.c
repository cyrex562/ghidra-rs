
/* WARNING: Removing unreachable block (ram,0x0047b014) */
/* WARNING: Removing unreachable block (ram,0x0047b058) */
/* WARNING: Removing unreachable block (ram,0x0047b08c) */
/* WARNING: Removing unreachable block (ram,0x0047b0a4) */

ulonglong __fixunssfsi(uint param_1)

{
  char cVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = 0;
  if (-1 < (int)param_1) {
    uVar3 = param_1 >> 0x17 & 0xff;
    if (0x7e < uVar3) {
      if (0xffffffdf < uVar3 - 0x9f) {
        uVar2 = (ulonglong)param_1 & 0xffffffff007fffff | 0x800000;
        cVar1 = (char)(param_1 >> 0x17);
        if (uVar3 < 0x96) {
          return uVar2 >> (0x16U - cVar1 & 0x1f) & 0xffffffff;
        }
        return uVar2 << (cVar1 + 10U & 0x1f) & 0xffffffff;
      }
      uVar2 = 0xffffffffffffffff;
    }
  }
  return uVar2 & 0xffffffff;
}

