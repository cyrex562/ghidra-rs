
undefined8 * FUN_14007f0d0(longlong param_1,int *param_2,int param_3)

{
  char *pcVar1;
  char *pcVar2;
  undefined8 *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  undefined8 *puVar7;
  char *pcVar8;
  char *pcVar9;
  longlong lVar10;
  undefined8 *puVar11;
  int iVar12;
  longlong lVar13;
  ulonglong uVar14;
  char *local_50;
  
  if (param_2 == (int *)0x0) {
    return (undefined8 *)0x0;
  }
  if ((param_1 != 0) && (param_2 < *(int **)(param_1 + 0x1f0))) {
    uVar4 = 0x80;
    if (*(int **)(param_1 + 0x1e0) <= param_2) goto LAB_14007f12a;
    if (*(int **)(param_1 + 0x1e8) <= param_2) {
      uVar4 = (uint)*(ushort *)(param_1 + 0x1a6);
      goto LAB_14007f12a;
    }
  }
  uVar4 = (*DAT_14011ca60)(param_2);
LAB_14007f12a:
  puVar7 = FUN_14001cfd0(param_1,(longlong)(int)uVar4);
  if (puVar7 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  iVar12 = *param_2;
  *puVar7 = *(undefined8 *)param_2;
  if (iVar12 < 1) {
    return puVar7;
  }
  pcVar9 = (char *)0x0;
  lVar13 = 0x20;
  local_50 = (char *)0x0;
  iVar12 = 0;
  do {
    pcVar1 = *(char **)((longlong)param_2 + lVar13 + -0x18);
    if (pcVar1 == (char *)0x0) {
      *(undefined8 *)((longlong)puVar7 + lVar13 + -0x18) = 0;
    }
    else {
      pcVar8 = FUN_14007fd20(param_1,pcVar1,param_3,(undefined8 *)0x0);
      *(char **)((longlong)puVar7 + lVar13 + -0x18) = pcVar8;
      if (pcVar8 != (char *)0x0 && *pcVar1 == -0x4f) {
        pcVar2 = *(char **)(pcVar8 + 0x18);
        if (pcVar2 == (char *)0x0) {
          pcVar1 = *(char **)(pcVar1 + 0x10);
          if (pcVar1 != local_50) {
            if (pcVar1 == (char *)0x0) {
              pcVar9 = (char *)0x0;
            }
            else {
              pcVar9 = FUN_14007fd20(param_1,pcVar1,param_3,(undefined8 *)0x0);
            }
            *(char **)(pcVar8 + 0x18) = pcVar9;
            local_50 = pcVar1;
          }
          *(char **)(pcVar8 + 0x10) = pcVar9;
        }
        else {
          local_50 = *(char **)(pcVar1 + 0x18);
          *(char **)(pcVar8 + 0x10) = pcVar2;
          pcVar9 = pcVar2;
        }
      }
    }
    puVar3 = *(undefined8 **)((longlong)param_2 + lVar13 + -0x10);
    if (puVar3 == (undefined8 *)0x0) {
      puVar11 = (undefined8 *)0x0;
    }
    else {
      lVar10 = FUN_1400d1d60((longlong)puVar3);
      uVar14 = lVar10 + 1;
      if (param_1 == 0) {
        puVar11 = (undefined8 *)FUN_140002c10(uVar14);
      }
      else {
        puVar11 = FUN_14001cfd0(param_1,uVar14);
      }
      if (puVar11 == (undefined8 *)0x0) {
        puVar11 = (undefined8 *)0x0;
      }
      else {
        FUN_1400d2d90(puVar11,puVar3,uVar14);
      }
    }
    *(undefined8 **)((longlong)puVar7 + lVar13 + -0x10) = puVar11;
    *(undefined1 *)((longlong)puVar7 + lVar13 + -8) =
         *(undefined1 *)((longlong)param_2 + lVar13 + -8);
    uVar5 = *(uint *)((longlong)param_2 + lVar13 + -4) & 3;
    uVar4 = *(uint *)((longlong)puVar7 + lVar13 + -4);
    *(uint *)((longlong)puVar7 + lVar13 + -4) = uVar4 & 0xfffffff8 | uVar5;
    uVar6 = *(uint *)((longlong)param_2 + lVar13 + -4) & 0x20;
    *(uint *)((longlong)puVar7 + lVar13 + -4) = uVar4 & 0xffffffd8 | uVar5 | uVar6;
    *(uint *)((longlong)puVar7 + lVar13 + -4) =
         uVar4 & 0xffffffc8 | uVar5 | uVar6 | *(uint *)((longlong)param_2 + lVar13 + -4) & 0x10;
    *(undefined4 *)((longlong)puVar7 + lVar13) = *(undefined4 *)((longlong)param_2 + lVar13);
    iVar12 = iVar12 + 1;
    lVar13 = lVar13 + 0x20;
  } while (iVar12 < *param_2);
  return puVar7;
}

