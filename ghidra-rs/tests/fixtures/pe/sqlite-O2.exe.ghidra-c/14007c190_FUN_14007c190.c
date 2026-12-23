
uint FUN_14007c190(longlong *param_1,longlong param_2)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  char cVar4;
  uint uVar5;
  undefined7 extraout_var;
  int iVar6;
  longlong *plVar7;
  int iVar8;
  int *piVar9;
  
  if ((param_2 != 0) && (param_1[2] != 0)) {
    do {
      uVar5 = (*(code *)param_1[2])(param_1,param_2);
      if (uVar5 != 0) {
        return uVar5 & 2;
      }
      piVar1 = *(int **)(param_2 + 0x20);
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        plVar7 = (longlong *)(piVar1 + 2);
        iVar6 = *piVar1 + 1;
        do {
          if ((*plVar7 != 0) && (uVar5 = FUN_14007c080((longlong)param_1,*plVar7), uVar5 != 0)) {
            return 2;
          }
          plVar7 = plVar7 + 4;
          iVar6 = iVar6 + -1;
        } while (1 < iVar6);
      }
      if ((*(longlong *)(param_2 + 0x30) != 0) &&
         (uVar5 = FUN_14007c080((longlong)param_1,*(longlong *)(param_2 + 0x30)), uVar5 != 0)) {
        return 2;
      }
      piVar1 = *(int **)(param_2 + 0x38);
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        plVar7 = (longlong *)(piVar1 + 2);
        iVar6 = *piVar1 + 1;
        do {
          if ((*plVar7 != 0) && (uVar5 = FUN_14007c080((longlong)param_1,*plVar7), uVar5 != 0)) {
            return 2;
          }
          plVar7 = plVar7 + 4;
          iVar6 = iVar6 + -1;
        } while (1 < iVar6);
      }
      if ((*(longlong *)(param_2 + 0x40) != 0) &&
         (uVar5 = FUN_14007c080((longlong)param_1,*(longlong *)(param_2 + 0x40)), uVar5 != 0)) {
        return 2;
      }
      piVar1 = *(int **)(param_2 + 0x48);
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        plVar7 = (longlong *)(piVar1 + 2);
        iVar6 = *piVar1 + 1;
        do {
          if ((*plVar7 != 0) && (uVar5 = FUN_14007c080((longlong)param_1,*plVar7), uVar5 != 0)) {
            return 2;
          }
          plVar7 = plVar7 + 4;
          iVar6 = iVar6 + -1;
        } while (1 < iVar6);
      }
      if ((*(longlong *)(param_2 + 0x60) != 0) &&
         (uVar5 = FUN_14007c080((longlong)param_1,*(longlong *)(param_2 + 0x60)), uVar5 != 0)) {
        return 2;
      }
      if (*(longlong *)(param_2 + 0x78) == 0) goto LAB_14007c379;
      pcVar2 = (code *)param_1[3];
      if (pcVar2 == FUN_14007c620) {
LAB_14007c366:
        cVar4 = FUN_14007c4c0(param_1,*(longlong *)(param_2 + 0x78),0);
        if ((int)CONCAT71(extraout_var,cVar4) != 0) {
          return 2;
        }
      }
      else if (*param_1 == 0) {
        if (pcVar2 == FUN_14007c630) goto LAB_14007c366;
      }
      else if ((pcVar2 == FUN_14007c630) || (1 < *(byte *)(*param_1 + 0x10c))) goto LAB_14007c366;
LAB_14007c379:
      piVar1 = *(int **)(param_2 + 0x28);
      if ((piVar1 != (int *)0x0) && (0 < *piVar1)) {
        piVar9 = piVar1 + 2;
        iVar6 = *piVar1;
        do {
          if ((*(longlong *)(piVar9 + 10) != 0) &&
             (uVar5 = FUN_14007c190(param_1,*(longlong *)(piVar9 + 10)), uVar5 != 0)) {
            return 2;
          }
          if ((((*(byte *)(piVar9 + 0x10) & 4) != 0) &&
              (piVar1 = *(int **)(piVar9 + 0x18), piVar1 != (int *)0x0)) && (0 < *piVar1)) {
            plVar7 = (longlong *)(piVar1 + 2);
            iVar8 = *piVar1 + 1;
            do {
              if ((*plVar7 != 0) && (uVar5 = FUN_14007c080((longlong)param_1,*plVar7), uVar5 != 0))
              {
                return 2;
              }
              plVar7 = plVar7 + 4;
              iVar8 = iVar8 + -1;
            } while (1 < iVar8);
          }
          piVar9 = piVar9 + 0x1c;
          iVar8 = iVar6 + -1;
          bVar3 = 0 < iVar6;
          iVar6 = iVar8;
        } while (iVar8 != 0 && bVar3);
      }
      if ((code *)param_1[3] != (code *)0x0) {
        (*(code *)param_1[3])(param_1,param_2);
      }
      param_2 = *(longlong *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
  return 0;
}

