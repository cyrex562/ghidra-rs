
/* WARNING: Removing unreachable block (ram,0x0047a09c) */
/* WARNING: Removing unreachable block (ram,0x0047a108) */
/* WARNING: Removing unreachable block (ram,0x0047a0ec) */

undefined8 __fixunsxfdi(undefined8 param_1,uint param_2)

{
  undefined8 uVar1;
  
  uVar1 = 0;
  if ((-1 < (short)param_2) && (param_2 = param_2 & 0x7fff, 0x3ffe < param_2)) {
    if (param_2 - 0x3fff < 0x40) {
      uVar1 = param_1;
      __lshrti3(0,param_1,0x3e - param_2 & 0x7f);
      if (param_2 - 0x3fff == 0x3f) {
        uVar1 = param_1;
      }
      return uVar1;
    }
    uVar1 = 0xffffffffffffffff;
  }
  return uVar1;
}

