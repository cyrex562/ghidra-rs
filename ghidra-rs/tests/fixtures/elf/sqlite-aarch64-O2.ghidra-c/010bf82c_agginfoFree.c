
void agginfoFree(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  puVar3 = (undefined8 *)param_2[4];
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_010bf88c:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_010bf88c;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010bf88c;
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
  puVar3 = (undefined8 *)param_2[6];
  if (puVar3 == (undefined8 *)0x0) {
LAB_010bf96c:
    if (param_1 == 0) goto LAB_010bf9b4;
  }
  else {
    if (param_1 == 0) {
LAB_010bf920:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
      goto LAB_010bf96c;
    }
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_010bf920;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010bf920;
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
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,param_2);
    return;
  }
  if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) {
LAB_010bf9b4:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x010bfa08. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010bf9b4;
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

