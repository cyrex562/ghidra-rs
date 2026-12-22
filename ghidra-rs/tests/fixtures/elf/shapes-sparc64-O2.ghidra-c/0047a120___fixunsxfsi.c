
/* WARNING: Removing unreachable block (ram,0x0047a120) */
/* WARNING: Removing unreachable block (ram,0x0047a18c) */
/* WARNING: Removing unreachable block (ram,0x0047a170) */

ulonglong __fixunsxfsi(ulonglong param_1,ushort param_2)

{
  ulonglong uVar1;
  
  uVar1 = 0;
  if ((-1 < (short)param_2) && (0x3ffe < (param_2 & 0x7fff))) {
    if ((param_2 & 0x7fff) < 0x401f) {
      __lshrti3(0,param_1,0x3eU - (longlong)(int)(short)param_2 & 0x7f);
      return param_1 & 0xffffffff;
    }
    uVar1 = 0xffffffffffffffff;
  }
  return uVar1 & 0xffffffff;
}

