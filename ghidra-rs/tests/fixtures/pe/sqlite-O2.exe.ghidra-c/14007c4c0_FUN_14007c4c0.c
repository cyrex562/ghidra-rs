
char FUN_14007c4c0(longlong param_1,longlong param_2,int param_3)

{
  int *piVar1;
  uint uVar2;
  int iVar3;
  longlong *plVar4;
  
  if (param_2 != 0) {
    do {
      piVar1 = *(int **)(param_2 + 0x18);
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        plVar4 = (longlong *)(piVar1 + 2);
        iVar3 = *piVar1 + 1;
        do {
          if ((*plVar4 != 0) && (uVar2 = FUN_14007c080(param_1,*plVar4), uVar2 != 0)) {
            return '\x02';
          }
          plVar4 = plVar4 + 4;
          iVar3 = iVar3 + -1;
        } while (1 < iVar3);
      }
      piVar1 = *(int **)(param_2 + 0x10);
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        plVar4 = (longlong *)(piVar1 + 2);
        iVar3 = *piVar1 + 1;
        do {
          if ((*plVar4 != 0) && (uVar2 = FUN_14007c080(param_1,*plVar4), uVar2 != 0)) {
            return '\x02';
          }
          plVar4 = plVar4 + 4;
          iVar3 = iVar3 + -1;
        } while (1 < iVar3);
      }
      if (((*(longlong *)(param_2 + 0x48) != 0) &&
          (uVar2 = FUN_14007c080(param_1,*(longlong *)(param_2 + 0x48)), uVar2 != 0)) ||
         ((*(longlong *)(param_2 + 0x28) != 0 &&
          (uVar2 = FUN_14007c080(param_1,*(longlong *)(param_2 + 0x28)), uVar2 != 0)))) {
        return '\x02';
      }
      if (*(longlong *)(param_2 + 0x30) == 0) {
        if (param_3 != 0) {
          return '\0';
        }
      }
      else {
        uVar2 = FUN_14007c080(param_1,*(longlong *)(param_2 + 0x30));
        if (uVar2 != 0 || param_3 != 0) {
          return (uVar2 != 0) * '\x02';
        }
      }
      param_2 = *(longlong *)(param_2 + 0x40);
    } while (param_2 != 0);
  }
  return '\0';
}

