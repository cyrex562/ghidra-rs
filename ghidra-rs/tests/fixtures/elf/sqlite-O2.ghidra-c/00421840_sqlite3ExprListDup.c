
undefined8 * sqlite3ExprListDup(long param_1,int *param_2,undefined4 param_3)

{
  undefined8 uVar1;
  char *pcVar2;
  long lVar3;
  int iVar4;
  undefined8 *puVar5;
  long lVar6;
  int *piVar7;
  long *plVar8;
  long local_58;
  long local_48;
  
  if (param_2 == (int *)0x0) {
    return (undefined8 *)0x0;
  }
  piVar7 = param_2;
  if ((param_1 != 0) && (param_2 < *(int **)(param_1 + 0x1e8))) {
    piVar7 = (int *)0x80;
    if (*(int **)(param_1 + 0x1d8) <= param_2) goto LAB_0042187f;
    if (*(int **)(param_1 + 0x1e0) <= param_2) {
      piVar7 = (int *)(ulong)*(ushort *)(param_1 + 0x19e);
      goto LAB_0042187f;
    }
  }
  iVar4 = (*DAT_004d9198)(param_2,piVar7);
  piVar7 = (int *)(long)iVar4;
LAB_0042187f:
  puVar5 = (undefined8 *)sqlite3DbMallocRawNN(param_1,piVar7);
  if (puVar5 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  uVar1 = *(undefined8 *)param_2;
  *puVar5 = uVar1;
  if ((int)uVar1 < 1) {
    return puVar5;
  }
  local_58 = 0;
  iVar4 = 0;
  local_48 = 0;
  plVar8 = puVar5 + 1;
  piVar7 = param_2 + 2;
  do {
    pcVar2 = *(char **)piVar7;
    if (pcVar2 == (char *)0x0) {
      *plVar8 = 0;
    }
    else {
      lVar6 = exprDup(param_1,pcVar2,param_3,0);
      *plVar8 = lVar6;
      if ((*pcVar2 == -0x4f) && (lVar6 != 0)) {
        lVar3 = *(long *)(lVar6 + 0x18);
        if (lVar3 == 0) {
          lVar3 = *(long *)(pcVar2 + 0x10);
          if (lVar3 != local_48) {
            local_58 = 0;
            if (lVar3 != 0) {
              local_58 = exprDup(param_1,lVar3,param_3,0);
            }
            *(long *)(lVar6 + 0x18) = local_58;
            local_48 = lVar3;
          }
          *(long *)(lVar6 + 0x10) = local_58;
        }
        else {
          local_48 = *(long *)(pcVar2 + 0x18);
          *(long *)(lVar6 + 0x10) = lVar3;
          local_58 = lVar3;
        }
      }
    }
    iVar4 = iVar4 + 1;
    lVar6 = sqlite3DbStrDup(param_1,*(undefined8 *)(piVar7 + 2));
    plVar8[1] = lVar6;
    *(char *)(plVar8 + 2) = (char)piVar7[4];
    *(byte *)((long)plVar8 + 0x11) =
         *(byte *)((long)piVar7 + 0x11) & 0x33 | *(byte *)((long)plVar8 + 0x11) & 200;
    *(int *)((long)plVar8 + 0x14) = piVar7[5];
    plVar8 = plVar8 + 3;
    piVar7 = piVar7 + 6;
  } while (iVar4 < *param_2);
  return puVar5;
}

