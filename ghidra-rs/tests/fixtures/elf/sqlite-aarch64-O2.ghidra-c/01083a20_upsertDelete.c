
void upsertDelete(long param_1,long *param_2)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long *plVar4;
  undefined8 *puVar5;
  
  do {
    plVar4 = (long *)param_2[4];
    if (*param_2 != 0) {
      exprListDeleteNN(param_1);
    }
    if (param_2[1] != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (param_2[2] != 0) {
      exprListDeleteNN(param_1);
    }
    if (param_2[3] != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    puVar5 = (undefined8 *)param_2[6];
    if (puVar5 == (undefined8 *)0x0) {
LAB_01083a64:
      if (param_1 != 0) goto LAB_01083a68;
LAB_01083b10:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(param_2);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(param_2);
    }
    else {
      if (param_1 == 0) {
LAB_01083b70:
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(puVar5);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar5);
        goto LAB_01083a64;
      }
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_01083b70;
        if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01083b70;
          uVar3 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar5;
          *puVar5 = uVar3;
        }
        else {
          uVar3 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar5;
          *puVar5 = uVar3;
        }
      }
      else {
        measureAllocationSize(param_1,puVar5);
      }
LAB_01083a68:
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(long **)(param_1 + 0x1e8) <= param_2) goto LAB_01083b10;
        if (param_2 < *(long **)(param_1 + 0x1d8)) {
          if (param_2 < *(long **)(param_1 + 0x1e0)) goto LAB_01083b10;
          lVar2 = *(long *)(param_1 + 0x1c0);
          *(long **)(param_1 + 0x1c0) = param_2;
          *param_2 = lVar2;
        }
        else {
          lVar2 = *(long *)(param_1 + 0x1d0);
          *(long **)(param_1 + 0x1d0) = param_2;
          *param_2 = lVar2;
        }
      }
      else {
        measureAllocationSize(param_1,param_2);
      }
    }
    param_2 = plVar4;
    if (plVar4 == (long *)0x0) {
      return;
    }
  } while( true );
}

