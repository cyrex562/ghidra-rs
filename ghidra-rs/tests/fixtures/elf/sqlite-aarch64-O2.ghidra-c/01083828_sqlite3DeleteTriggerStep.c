
void sqlite3DeleteTriggerStep(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  
  if (param_2 != (undefined8 *)0x0) {
    do {
      puVar3 = (undefined8 *)param_2[10];
      if (param_2[5] != 0) {
        sqlite3ExprDeleteNN(param_1);
      }
      if (param_2[6] != 0) {
        exprListDeleteNN(param_1);
      }
      if (param_2[2] != 0) {
        clearSelect(param_1,param_2[2],1);
      }
      sqlite3IdListDelete(param_1,param_2[7]);
      if (param_2[8] != 0) {
        upsertDelete(param_1);
      }
      sqlite3SrcListDelete(param_1,param_2[4]);
      puVar4 = (undefined8 *)param_2[9];
      if (puVar4 == (undefined8 *)0x0) {
LAB_01083870:
        if (param_1 != 0) goto LAB_01083874;
LAB_01083938:
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(param_2);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(param_2);
      }
      else {
        if (param_1 == 0) {
LAB_01083998:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar4);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar4);
          goto LAB_01083870;
        }
        if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar4) goto LAB_01083998;
          if (puVar4 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar4 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083998;
            uVar2 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar4;
            *puVar4 = uVar2;
          }
          else {
            uVar2 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar4;
            *puVar4 = uVar2;
          }
        }
        else {
          measureAllocationSize(param_1,puVar4);
        }
LAB_01083874:
        if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) goto LAB_01083938;
          if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083938;
            uVar2 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = param_2;
            *param_2 = uVar2;
          }
          else {
            uVar2 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = param_2;
            *param_2 = uVar2;
          }
        }
        else {
          measureAllocationSize(param_1,param_2);
        }
      }
      param_2 = puVar3;
    } while (puVar3 != (undefined8 *)0x0);
  }
  return;
}

