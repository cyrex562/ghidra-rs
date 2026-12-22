
/* WARNING: Removing unreachable block (ram,0x0047a8fc) */
/* WARNING: Removing unreachable block (ram,0x0047a98c) */
/* WARNING: Removing unreachable block (ram,0x0047a9a0) */
/* WARNING: Removing unreachable block (ram,0x0047a934) */

ulonglong __fixunsdfdi(ulonglong param_1)

{
  char cVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = 0;
  if (-1 < (longlong)param_1) {
    uVar3 = (uint)(param_1 >> 0x34) & 0x7ff;
    if (0x3fe < uVar3) {
      if (uVar3 - 0x43f < 0xffffffc0) {
        return 0xffffffffffffffff;
      }
      uVar2 = param_1 & 0xfffffffffffff | 0x10000000000000;
      cVar1 = (char)(param_1 >> 0x34);
      if (uVar3 < 0x433) {
        return uVar2 >> (0x33U - cVar1 & 0x3f);
      }
      uVar2 = uVar2 << (cVar1 + 0xdU & 0x3f);
    }
  }
  return uVar2;
}

