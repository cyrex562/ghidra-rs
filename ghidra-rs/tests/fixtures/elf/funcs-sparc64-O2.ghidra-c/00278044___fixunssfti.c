
/* WARNING: Removing unreachable block (ram,0x00278044) */
/* WARNING: Removing unreachable block (ram,0x002780cc) */
/* WARNING: Removing unreachable block (ram,0x002780b4) */

undefined8 __fixunssfti(uint param_1)

{
  undefined8 uVar1;
  uint uVar2;
  
  uVar1 = 0;
  if (-1 < (int)param_1) {
    uVar2 = param_1 >> 0x17 & 0xff;
    if ((0x7e < uVar2) && (uVar1 = 0xffffffffffffffff, uVar2 != 0xff)) {
      if (uVar2 < 0x96) {
        return 0;
      }
      uVar1 = 0;
      __ashlti3(0,param_1 & 0x7fffff | 0x800000,(param_1 >> 0x17) + 0x6a & 0x7f);
    }
  }
  return uVar1;
}

