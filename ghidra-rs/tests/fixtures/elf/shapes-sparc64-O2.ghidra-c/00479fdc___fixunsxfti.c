
/* WARNING: Removing unreachable block (ram,0x0047a04c) */
/* WARNING: Removing unreachable block (ram,0x00479fdc) */
/* WARNING: Removing unreachable block (ram,0x0047a088) */
/* WARNING: Removing unreachable block (ram,0x0047a070) */

ulonglong __fixunsxfti(undefined8 param_1,ushort param_2)

{
  ulonglong uVar1;
  
  uVar1 = 0;
  if ((short)param_2 < 0) {
    return 0;
  }
  param_2 = param_2 & 0x7fff;
  if ((0x3ffe < param_2) && (uVar1 = 0xffffffffffffffff, param_2 < 0x407f)) {
    if (0x403d < param_2) {
      uVar1 = 0;
      __ashlti3(0,param_1,param_2 + 0x42 & 0x7f);
      return uVar1;
    }
    uVar1 = 0;
    __lshrti3(0,param_1,0x3e - param_2 & 0x7f);
    uVar1 = uVar1 & 0xffff;
  }
  return uVar1;
}

