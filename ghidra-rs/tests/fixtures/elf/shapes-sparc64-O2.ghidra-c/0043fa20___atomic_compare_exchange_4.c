
/* WARNING: Removing unreachable block (ram,0x0043fa20) */
/* WARNING: Removing unreachable block (ram,0x0043fa54) */
/* WARNING: Removing unreachable block (ram,0x0043fa68) */

undefined8 __atomic_compare_exchange_4(longlong param_1,int *param_2,int param_3)

{
  int iVar1;
  longlong lVar2;
  int iVar3;
  
  iVar1 = *param_2;
  lVar2 = segment(0x80);
  iVar3 = *(int *)(param_1 + lVar2);
  if (iVar1 == iVar3) {
    *(int *)(param_1 + lVar2) = param_3;
  }
  if (iVar3 == iVar1) {
    return 1;
  }
  *param_2 = iVar3;
  return 0;
}

