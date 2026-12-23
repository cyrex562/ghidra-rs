
void sqlite3DeleteTrigger(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  if (*(char *)((long)param_2 + 0x12) != '\0') {
    return;
  }
  sqlite3DeleteTriggerStep(param_1,param_2[7]);
  puVar3 = (undefined8 *)*param_2;
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_01030ad4:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_01030ad4;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01030ad4;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar3;
        *puVar3 = uVar2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar3;
        *puVar3 = uVar2;
      }
    }
    else {
      measureAllocationSize(param_1,puVar3);
    }
  }
  puVar3 = (undefined8 *)param_2[1];
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_01030b68:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_01030b68;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01030b68;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar3;
        *puVar3 = uVar2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar3;
        *puVar3 = uVar2;
      }
    }
    else {
      measureAllocationSize(param_1,puVar3);
    }
  }
  if (param_2[3] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  sqlite3IdListDelete(param_1,param_2[4]);
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01030c18;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
      }
      *param_2 = uVar2;
      return;
    }
  }
LAB_01030c18:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x01030c6c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

