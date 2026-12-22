
/* WARNING: Removing unreachable block (ram,0x0047fd94) */
/* WARNING: Removing unreachable block (ram,0x0047fdcc) */
/* WARNING: Removing unreachable block (ram,0x0047fddc) */

longlong __mulsi3(ulonglong param_1,ulonglong param_2)

{
  longlong lVar1;
  
  if ((int)param_1 == 0) {
    return 0;
  }
  lVar1 = 0;
  do {
    lVar1 = (-(param_1 & 1) & param_2) + lVar1;
    param_1 = (param_1 & 0xffffffff) >> 1;
    param_2 = param_2 << 1;
  } while ((int)param_1 != 0);
  return (longlong)(int)lVar1;
}

