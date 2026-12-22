
/* WARNING: Removing unreachable block (ram,0x0044032c) */
/* WARNING: Removing unreachable block (ram,0x00440364) */

ulonglong __atomic_fetch_nand_8(ulonglong *param_1,ulonglong param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  bool bVar4;
  
  uVar2 = *param_1;
  do {
    lVar1 = segment(0x80);
    uVar3 = *(ulonglong *)((longlong)param_1 + lVar1);
    if (uVar2 == uVar3) {
      *(ulonglong *)((longlong)param_1 + lVar1) = uVar2 & param_2 ^ 0xffffffffffffffff;
    }
    bVar4 = uVar3 != uVar2;
    uVar2 = uVar3;
  } while (bVar4);
  return uVar3;
}

