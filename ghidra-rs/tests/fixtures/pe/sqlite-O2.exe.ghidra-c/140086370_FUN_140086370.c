
undefined8 FUN_140086370(longlong param_1,longlong param_2)

{
  int *piVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  int *piVar6;
  int iVar7;
  longlong lVar8;
  ulonglong uVar9;
  
  piVar1 = *(int **)(param_2 + 0x28);
  iVar7 = *piVar1;
  if ((longlong)iVar7 == 0) {
    return 0;
  }
  plVar2 = *(longlong **)(param_1 + 0x28);
  lVar3 = *plVar2;
  lVar4 = plVar2[2];
  lVar8 = lVar4 + iVar7;
  plVar2[2] = lVar8;
  puVar5 = (undefined8 *)plVar2[3];
  uVar9 = lVar8 * 4;
  if (puVar5 == (undefined8 *)0x0) {
    puVar5 = FUN_14001cfd0(lVar3,uVar9);
  }
  else {
    if (puVar5 < *(undefined8 **)(lVar3 + 0x1f0)) {
      if (puVar5 < *(undefined8 **)(lVar3 + 0x1e0)) {
        if ((*(undefined8 **)(lVar3 + 0x1e8) <= puVar5) && (uVar9 <= *(ushort *)(lVar3 + 0x1a6)))
        goto LAB_14008640f;
      }
      else if (uVar9 < 0x81) goto LAB_14008640f;
    }
    puVar5 = FUN_14001d080(lVar3,puVar5,uVar9);
  }
  if (puVar5 == (undefined8 *)0x0) {
    plVar2[2] = 0;
    return 2;
  }
  iVar7 = *piVar1;
LAB_14008640f:
  plVar2[3] = (longlong)puVar5;
  if (0 < iVar7) {
    piVar6 = piVar1 + 0x13;
    lVar8 = 0;
    do {
      *(int *)((longlong)puVar5 + lVar8 * 4 + lVar4 * 4) = *piVar6;
      lVar8 = lVar8 + 1;
      piVar6 = piVar6 + 0x1c;
    } while (lVar8 < *piVar1);
  }
  return 0;
}

