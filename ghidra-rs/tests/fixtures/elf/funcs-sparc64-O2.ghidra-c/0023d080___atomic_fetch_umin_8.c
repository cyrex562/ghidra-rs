
/* WARNING: Removing unreachable block (ram,0x0023d080) */
/* WARNING: Removing unreachable block (ram,0x0023d0bc) */

ulonglong __atomic_fetch_umin_8(ulonglong *param_1,ulonglong param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar4;
  ulonglong uVar3;
  bool bVar5;
  
  uVar2 = *param_1;
  do {
    uVar4 = param_2;
    if (uVar2 <= param_2) {
      uVar4 = uVar2;
    }
    lVar1 = segment(0x80);
    uVar3 = *(ulonglong *)((longlong)param_1 + lVar1);
    if (uVar2 == uVar3) {
      *(ulonglong *)((longlong)param_1 + lVar1) = uVar4;
    }
    bVar5 = uVar3 != uVar2;
    uVar2 = uVar3;
  } while (bVar5);
  return uVar3;
}

