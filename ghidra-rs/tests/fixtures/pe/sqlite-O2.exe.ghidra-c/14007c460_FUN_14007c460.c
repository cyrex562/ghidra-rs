
void FUN_14007c460(longlong param_1,int *param_2)

{
  uint uVar1;
  int iVar2;
  longlong *plVar3;
  
  if ((param_2 != (int *)0x0) && (iVar2 = *param_2, 0 < iVar2)) {
    plVar3 = (longlong *)(param_2 + 2);
    for (; ((*plVar3 == 0 || (uVar1 = FUN_14007c080(param_1,*plVar3), uVar1 == 0)) && (1 < iVar2));
        iVar2 = iVar2 + -1) {
      plVar3 = plVar3 + 4;
    }
  }
  return;
}

