
void sqlite3WindowDelete(long param_1,undefined8 *param_2)

{
  int iVar1;
  long *plVar2;
  undefined8 uVar3;
  long lVar4;
  undefined8 *puVar5;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  plVar2 = (long *)param_2[7];
  if (plVar2 != (long *)0x0) {
    lVar4 = param_2[8];
    *plVar2 = lVar4;
    if (lVar4 != 0) {
      *(long **)(lVar4 + 0x38) = plVar2;
    }
    param_2[7] = 0;
  }
  if (param_2[9] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (param_2[2] != 0) {
    exprListDeleteNN(param_1);
  }
  if (param_2[3] != 0) {
    exprListDeleteNN(param_1);
  }
  if (param_2[6] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (param_2[5] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  puVar5 = (undefined8 *)*param_2;
  if (puVar5 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_0107dca0:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar5);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar5);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107dca0;
      if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107dca0;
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
  }
  puVar5 = (undefined8 *)param_2[1];
  if (puVar5 == (undefined8 *)0x0) {
LAB_0107dd80:
    if (param_1 == 0) goto LAB_0107ddc8;
  }
  else {
    if (param_1 == 0) {
LAB_0107dd34:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar5);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar5);
      goto LAB_0107dd80;
    }
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0107dd34;
      if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107dd34;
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
  }
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,param_2);
    return;
  }
  if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) {
LAB_0107ddc8:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0107de1c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107ddc8;
    uVar3 = *(undefined8 *)(param_1 + 0x1c0);
    *(undefined8 **)(param_1 + 0x1c0) = param_2;
  }
  else {
    uVar3 = *(undefined8 *)(param_1 + 0x1d0);
    *(undefined8 **)(param_1 + 0x1d0) = param_2;
  }
  *param_2 = uVar3;
  return;
}

