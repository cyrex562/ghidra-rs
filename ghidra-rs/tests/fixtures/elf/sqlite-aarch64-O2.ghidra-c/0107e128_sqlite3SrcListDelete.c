
void sqlite3SrcListDelete(long param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  ushort *puVar6;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  if (0 < *param_2) {
    iVar2 = 0;
    puVar6 = (ushort *)((long)param_2 + 0x45);
    do {
      puVar5 = *(undefined8 **)((long)puVar6 + -0x35);
      if (puVar5 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_0107e1d8:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar5);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar5);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107e1d8;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e1d8;
            uVar4 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar5;
            *puVar5 = uVar4;
          }
          else {
            uVar4 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar5;
            *puVar5 = uVar4;
          }
        }
        else {
          measureAllocationSize(param_1,puVar5);
        }
      }
      puVar5 = *(undefined8 **)((long)puVar6 + -0x2d);
      if (puVar5 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_0107e258:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar5);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar5);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107e258;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e258;
            uVar4 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar5;
            *puVar5 = uVar4;
          }
          else {
            uVar4 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar5;
            *puVar5 = uVar4;
          }
        }
        else {
          measureAllocationSize(param_1,puVar5);
        }
      }
      puVar5 = *(undefined8 **)((long)puVar6 + -0x25);
      if (puVar5 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_0107e2d8:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar5);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar5);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107e2d8;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e2d8;
            uVar4 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar5;
            *puVar5 = uVar4;
          }
          else {
            uVar4 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar5;
            *puVar5 = uVar4;
          }
        }
        else {
          measureAllocationSize(param_1,puVar5);
        }
      }
      if (((*puVar6 >> 1 & 1) != 0) &&
         (puVar5 = *(undefined8 **)((long)puVar6 + 0x23), puVar5 != (undefined8 *)0x0)) {
        if (param_1 == 0) {
LAB_0107e360:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar5);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar5);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107e360;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e360;
            uVar4 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar5;
            *puVar5 = uVar4;
          }
          else {
            uVar4 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar5;
            *puVar5 = uVar4;
          }
        }
        else {
          measureAllocationSize(param_1,puVar5);
        }
      }
      if (((*puVar6 >> 2 & 1) != 0) && (*(long *)((long)puVar6 + 0x23) != 0)) {
        exprListDeleteNN(param_1);
      }
      lVar3 = *(long *)((long)puVar6 + -0x1d);
      if ((lVar3 != 0) &&
         (((param_1 != 0 && (*(long *)(param_1 + 0x2f8) != 0)) ||
          (iVar1 = *(int *)(lVar3 + 0x2c) + -1, *(int *)(lVar3 + 0x2c) = iVar1, iVar1 == 0)))) {
        deleteTable(param_1);
      }
      if (*(long *)((long)puVar6 + -0x15) != 0) {
        clearSelect(param_1,*(long *)((long)puVar6 + -0x15),1);
      }
      if (*(long *)((long)puVar6 + 0xb) != 0) {
        sqlite3ExprDeleteNN(param_1);
      }
      if (*(long *)((long)puVar6 + 0x13) != 0) {
        sqlite3IdListDelete(param_1);
      }
      iVar2 = iVar2 + 1;
      puVar6 = puVar6 + 0x38;
    } while (iVar2 < *param_2);
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(int **)(param_1 + 0x1e8)) {
      if (param_2 < *(int **)(param_1 + 0x1d8)) {
        if (param_2 < *(int **)(param_1 + 0x1e0)) goto LAB_0107e4e8;
        uVar4 = *(undefined8 *)(param_1 + 0x1c0);
        *(int **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar4 = *(undefined8 *)(param_1 + 0x1d0);
        *(int **)(param_1 + 0x1d0) = param_2;
      }
      *(undefined8 *)param_2 = uVar4;
      return;
    }
  }
LAB_0107e4e8:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0107e540. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

