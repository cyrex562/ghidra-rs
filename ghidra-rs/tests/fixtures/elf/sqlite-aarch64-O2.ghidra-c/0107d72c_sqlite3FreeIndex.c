
void sqlite3FreeIndex(long param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  if (param_2[9] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (param_2[10] != 0) {
    exprListDeleteNN(param_1);
  }
  puVar3 = (undefined8 *)param_2[4];
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_0107d7ac:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_0107d7ac;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107d7ac;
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
  if (((*(ushort *)((long)param_2 + 99) >> 4 & 1) == 0) ||
     (puVar3 = (undefined8 *)param_2[8], puVar3 == (undefined8 *)0x0)) {
LAB_0107d894:
    if (param_1 == 0) goto LAB_0107d8dc;
  }
  else {
    if (param_1 == 0) {
LAB_0107d848:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
      goto LAB_0107d894;
    }
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_0107d848;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107d848;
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
LAB_0107d8dc:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(param_2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0107d930. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107d8dc;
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

