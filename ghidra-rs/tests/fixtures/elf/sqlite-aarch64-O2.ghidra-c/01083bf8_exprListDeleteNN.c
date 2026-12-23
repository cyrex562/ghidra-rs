
void exprListDeleteNN(long param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  long lVar5;
  
  lVar5 = 8;
  iVar2 = *param_2 + 1;
  do {
    if (*(long *)((long)param_2 + lVar5) != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    puVar4 = (undefined8 *)((long *)((long)param_2 + lVar5))[1];
    if (puVar4 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_01083ca8:
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(puVar4);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar4);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar4) goto LAB_01083ca8;
        if (puVar4 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar4 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083ca8;
          uVar3 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar4;
          *puVar4 = uVar3;
        }
        else {
          uVar3 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar4;
          *puVar4 = uVar3;
        }
      }
      else {
        measureAllocationSize(param_1,puVar4);
      }
    }
    iVar2 = iVar2 + -1;
    lVar5 = lVar5 + 0x18;
  } while (1 < iVar2);
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(int **)(param_1 + 0x1e8)) {
      if (param_2 < *(int **)(param_1 + 0x1d8)) {
        if (param_2 < *(int **)(param_1 + 0x1e0)) goto LAB_01083d58;
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(int **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(int **)(param_1 + 0x1d0) = param_2;
      }
      *(undefined8 *)param_2 = uVar3;
      return;
    }
  }
LAB_01083d58:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x01083da4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

