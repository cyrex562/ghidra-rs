
/* WARNING: Removing unreachable block (ram,0x00480cbc) */
/* WARNING: Removing unreachable block (ram,0x00480d08) */

longlong __cmpti2(longlong param_1,ulonglong param_2,longlong param_3,ulonglong param_4)

{
  bool bVar1;
  bool bVar2;
  
  bVar2 = param_3 <= param_1;
  if (param_1 == param_3) {
    bVar2 = param_4 <= param_2;
  }
  bVar1 = param_1 != param_3 && param_3 <= param_1;
  if (param_1 == param_3) {
    bVar1 = param_4 < param_2;
  }
  return (longlong)(int)(((uint)bVar1 - (uint)!bVar2) + 1);
}

