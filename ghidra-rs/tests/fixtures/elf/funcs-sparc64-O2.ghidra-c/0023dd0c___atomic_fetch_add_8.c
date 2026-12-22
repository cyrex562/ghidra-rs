
/* WARNING: Removing unreachable block (ram,0x0023dd0c) */
/* WARNING: Removing unreachable block (ram,0x0023dd40) */

longlong __atomic_fetch_add_8(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  bool bVar4;
  
  lVar2 = *param_1;
  do {
    lVar1 = segment(0x80);
    lVar3 = *(longlong *)((longlong)param_1 + lVar1);
    if (lVar2 == lVar3) {
      *(longlong *)((longlong)param_1 + lVar1) = lVar2 + param_2;
    }
    bVar4 = lVar3 != lVar2;
    lVar2 = lVar3;
  } while (bVar4);
  return lVar3;
}

