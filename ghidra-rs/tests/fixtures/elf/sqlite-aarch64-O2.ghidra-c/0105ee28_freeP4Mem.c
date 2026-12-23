
void freeP4Mem(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  if ((*(int *)(param_2 + 4) == 0) ||
     (puVar3 = (undefined8 *)param_2[3], puVar3 == (undefined8 *)0x0)) {
LAB_0105eee4:
    if (param_1 == 0) goto LAB_0105ef28;
  }
  else {
    if (param_1 == 0) {
LAB_0105ee90:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
      goto LAB_0105eee4;
    }
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_0105ee90;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0105ee90;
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
LAB_0105ef28:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0105ef7c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0105ef28;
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

