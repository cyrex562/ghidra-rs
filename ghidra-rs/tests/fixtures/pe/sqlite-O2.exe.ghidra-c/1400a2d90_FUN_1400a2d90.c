
ulonglong FUN_1400a2d90(undefined4 *param_1,char *param_2)

{
  uint uVar1;
  int *piVar2;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  int *piVar9;
  
  uVar1 = *(uint *)(param_2 + 4);
  if (*param_2 == -0x5a) {
    if ((uVar1 & 8) != 0) {
      uVar8 = 0;
      if ((uVar1 & 0x804000) != 0) {
        return 0;
      }
LAB_1400a2e37:
      if (*(char **)(param_2 + 0x10) != (char *)0x0) {
        uVar4 = FUN_1400a2d90(param_1,*(char **)(param_2 + 0x10));
        uVar8 = uVar8 | uVar4;
      }
      if (*(char **)(param_2 + 0x18) == (char *)0x0) {
        if ((*(uint *)(param_2 + 4) & 0x800) == 0) {
          piVar2 = *(int **)(param_2 + 0x20);
          if ((piVar2 != (int *)0x0) && (iVar3 = *piVar2, 0 < iVar3)) {
            piVar9 = piVar2 + 2;
            uVar4 = 0;
            lVar7 = 0;
            do {
              if (*(char **)piVar9 != (char *)0x0) {
                uVar5 = FUN_1400a2d90(param_1,*(char **)piVar9);
                uVar4 = uVar4 | uVar5;
                iVar3 = *piVar2;
              }
              lVar7 = lVar7 + 1;
              piVar9 = piVar9 + 8;
            } while (lVar7 < iVar3);
            uVar8 = uVar8 | uVar4;
          }
        }
        else {
          if ((*(uint *)(param_2 + 4) & 0x20) != 0) {
            *param_1 = 1;
          }
          uVar4 = FUN_1400a2af0(param_1,*(longlong *)(param_2 + 0x20));
          uVar8 = uVar8 | uVar4;
        }
      }
      else {
        uVar4 = FUN_1400a2d90(param_1,*(char **)(param_2 + 0x18));
        uVar8 = uVar8 | uVar4;
      }
      if ((*param_2 != -0x55) && (*param_2 != -0x59)) {
        return uVar8;
      }
      if ((param_2[7] & 1U) == 0) {
        return uVar8;
      }
      lVar7 = *(longlong *)(param_2 + 0x40);
      piVar2 = *(int **)(lVar7 + 0x10);
      if ((piVar2 == (int *)0x0) || (iVar3 = *piVar2, iVar3 < 1)) {
        uVar4 = 0;
      }
      else {
        piVar9 = piVar2 + 2;
        uVar4 = 0;
        lVar7 = 0;
        do {
          if (*(char **)piVar9 != (char *)0x0) {
            uVar5 = FUN_1400a2d90(param_1,*(char **)piVar9);
            uVar4 = uVar4 | uVar5;
            iVar3 = *piVar2;
          }
          lVar7 = lVar7 + 1;
          piVar9 = piVar9 + 8;
        } while (lVar7 < iVar3);
        lVar7 = *(longlong *)(param_2 + 0x40);
      }
      piVar2 = *(int **)(lVar7 + 0x18);
      if ((piVar2 == (int *)0x0) || (iVar3 = *piVar2, iVar3 < 1)) {
        uVar5 = 0;
      }
      else {
        piVar9 = piVar2 + 2;
        uVar5 = 0;
        lVar7 = 0;
        do {
          if (*(char **)piVar9 != (char *)0x0) {
            uVar6 = FUN_1400a2d90(param_1,*(char **)piVar9);
            uVar5 = uVar5 | uVar6;
            iVar3 = *piVar2;
          }
          lVar7 = lVar7 + 1;
          piVar9 = piVar9 + 8;
        } while (lVar7 < iVar3);
        lVar7 = *(longlong *)(param_2 + 0x40);
      }
      if (*(char **)(lVar7 + 0x48) == (char *)0x0) {
        uVar6 = 0;
      }
      else {
        uVar6 = FUN_1400a2d90(param_1,*(char **)(lVar7 + 0x48));
      }
      return uVar8 | uVar4 | uVar5 | uVar6;
    }
    if (0 < (longlong)(int)param_1[1]) {
      lVar7 = 0;
      do {
        if (param_1[lVar7 + 2] == *(int *)(param_2 + 0x2c)) {
          return 1L << ((byte)lVar7 & 0x3f);
        }
        lVar7 = lVar7 + 1;
      } while ((int)param_1[1] != lVar7);
      return 0;
    }
  }
  else if ((uVar1 & 0x804000) == 0) {
    if ((*param_2 == -0x4e) && (0 < (longlong)(int)param_1[1])) {
      uVar8 = 0;
      lVar7 = 0;
      do {
        if (param_1[lVar7 + 2] == *(int *)(param_2 + 0x2c)) {
          uVar8 = 1L << ((byte)lVar7 & 0x3f);
          break;
        }
        lVar7 = lVar7 + 1;
      } while ((int)param_1[1] != lVar7);
    }
    else {
      uVar8 = 0;
    }
    goto LAB_1400a2e37;
  }
  return 0;
}

