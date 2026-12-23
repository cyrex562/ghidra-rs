
ulonglong FUN_1400a2af0(undefined4 *param_1,longlong param_2)

{
  int *piVar1;
  int *piVar2;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  int *piVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  
  if (param_2 == 0) {
    uVar7 = 0;
  }
  else {
    uVar7 = 0;
    do {
      piVar1 = *(int **)(param_2 + 0x20);
      piVar2 = *(int **)(param_2 + 0x28);
      if (piVar1 != (int *)0x0) {
        iVar3 = *piVar1;
        if (0 < iVar3) {
          piVar8 = piVar1 + 2;
          lVar11 = 0;
          uVar9 = 0;
          do {
            if (*(char **)piVar8 != (char *)0x0) {
              uVar4 = FUN_1400a2d90(param_1,*(char **)piVar8);
              uVar9 = uVar9 | uVar4;
              iVar3 = *piVar1;
            }
            lVar11 = lVar11 + 1;
            piVar8 = piVar8 + 8;
          } while (lVar11 < iVar3);
          uVar7 = uVar7 | uVar9;
        }
      }
      piVar1 = *(int **)(param_2 + 0x38);
      if (piVar1 == (int *)0x0) {
LAB_1400a2bf0:
        uVar9 = 0;
      }
      else {
        iVar3 = *piVar1;
        if (iVar3 < 1) goto LAB_1400a2bf0;
        piVar8 = piVar1 + 2;
        lVar11 = 0;
        uVar9 = 0;
        do {
          if (*(char **)piVar8 != (char *)0x0) {
            uVar4 = FUN_1400a2d90(param_1,*(char **)piVar8);
            uVar9 = uVar9 | uVar4;
            iVar3 = *piVar1;
          }
          lVar11 = lVar11 + 1;
          piVar8 = piVar8 + 8;
        } while (lVar11 < iVar3);
      }
      piVar1 = *(int **)(param_2 + 0x48);
      if (piVar1 == (int *)0x0) {
LAB_1400a2c50:
        uVar4 = 0;
      }
      else {
        iVar3 = *piVar1;
        if (iVar3 < 1) goto LAB_1400a2c50;
        piVar8 = piVar1 + 2;
        lVar11 = 0;
        uVar4 = 0;
        do {
          if (*(char **)piVar8 != (char *)0x0) {
            uVar5 = FUN_1400a2d90(param_1,*(char **)piVar8);
            uVar4 = uVar4 | uVar5;
            iVar3 = *piVar1;
          }
          lVar11 = lVar11 + 1;
          piVar8 = piVar8 + 8;
        } while (lVar11 < iVar3);
      }
      if (*(char **)(param_2 + 0x30) == (char *)0x0) {
        uVar5 = 0;
      }
      else {
        uVar5 = FUN_1400a2d90(param_1,*(char **)(param_2 + 0x30));
      }
      if (*(char **)(param_2 + 0x40) == (char *)0x0) {
        uVar6 = 0;
      }
      else {
        uVar6 = FUN_1400a2d90(param_1,*(char **)(param_2 + 0x40));
      }
      uVar7 = uVar7 | uVar9 | uVar4 | uVar5 | uVar6;
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        lVar11 = 0;
        do {
          uVar9 = FUN_1400a2af0(param_1,*(longlong *)(piVar2 + lVar11 * 0x1c + 0xc));
          if (*(char **)(piVar2 + lVar11 * 0x1c + 0x14) == (char *)0x0) {
            uVar4 = 0;
          }
          else {
            uVar4 = FUN_1400a2d90(param_1,*(char **)(piVar2 + lVar11 * 0x1c + 0x14));
          }
          uVar7 = uVar7 | uVar9 | uVar4;
          if (((*(byte *)(piVar2 + lVar11 * 0x1c + 0x12) & 4) != 0) &&
             (piVar1 = *(int **)(piVar2 + lVar11 * 0x1c + 0x1a), piVar1 != (int *)0x0)) {
            iVar3 = *piVar1;
            if (0 < iVar3) {
              piVar8 = piVar1 + 2;
              lVar10 = 0;
              uVar9 = 0;
              do {
                if (*(char **)piVar8 != (char *)0x0) {
                  uVar4 = FUN_1400a2d90(param_1,*(char **)piVar8);
                  uVar9 = uVar9 | uVar4;
                  iVar3 = *piVar1;
                }
                lVar10 = lVar10 + 1;
                piVar8 = piVar8 + 8;
              } while (lVar10 < iVar3);
              uVar7 = uVar7 | uVar9;
            }
          }
          lVar11 = lVar11 + 1;
        } while (lVar11 < *piVar2);
      }
      param_2 = *(longlong *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
  return uVar7;
}

