
/* WARNING: Removing unreachable block (ram,0x0023dd48) */
/* WARNING: Removing unreachable block (ram,0x0023dd80) */

int __atomic_fetch_add_4(int *param_1,int param_2)

{
  longlong lVar1;
  int iVar2;
  int iVar3;
  bool bVar4;
  
  iVar3 = *param_1;
  do {
    lVar1 = segment(0x80);
    iVar2 = *(int *)((longlong)param_1 + lVar1);
    if (iVar3 == iVar2) {
      *(int *)((longlong)param_1 + lVar1) = iVar3 + param_2;
    }
    bVar4 = iVar2 != iVar3;
    iVar3 = iVar2;
  } while (bVar4);
  return iVar2;
}

