
/* WARNING: Removing unreachable block (ram,0x0047a9a8) */
/* WARNING: Removing unreachable block (ram,0x0047a9e8) */
/* WARNING: Removing unreachable block (ram,0x0047aa3c) */

ulonglong __fixunsdfsi(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  
  uVar1 = 0;
  if (-1 < (longlong)param_1) {
    uVar2 = (uint)(param_1 >> 0x34) & 0x7ff;
    if (0x3fe < uVar2) {
      if (0xffffffdf < uVar2 - 0x41f) {
        return (param_1 & 0xfffffffffffff | 0x10000000000000) >>
               (0x33U - (char)(param_1 >> 0x34) & 0x3f) & 0xffffffff;
      }
      uVar1 = 0xffffffffffffffff;
    }
  }
  return uVar1 & 0xffffffff;
}

