
void sqlite3DeleteColumnNames(long param_1,long param_2)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  
  puVar4 = *(undefined8 **)(param_2 + 8);
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
  if (0 < *(short *)(param_2 + 0x36)) {
    iVar2 = 0;
    do {
      puVar5 = (undefined8 *)*puVar4;
      if (puVar5 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_0108351c:
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(puVar5);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar5);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) goto LAB_0108351c;
          if (puVar5 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar5 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0108351c;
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
      iVar2 = iVar2 + 1;
      puVar4 = puVar4 + 2;
    } while (iVar2 < *(short *)(param_2 + 0x36));
    puVar4 = *(undefined8 **)(param_2 + 8);
    if (puVar4 == (undefined8 *)0x0) goto LAB_01083604;
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar4);
      goto LAB_01083604;
    }
    if (puVar4 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar4) {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_01083604;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar4) {
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_01083604;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(puVar4);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar4);
LAB_01083604:
  if ((*(char *)(param_2 + 0x3f) == '\0') && (*(long *)(param_2 + 0x50) != 0)) {
    exprListDeleteNN(param_1);
  }
  if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
    *(undefined8 *)(param_2 + 8) = 0;
    *(undefined2 *)(param_2 + 0x36) = 0;
    if (*(char *)(param_2 + 0x3f) == '\0') {
      *(undefined8 *)(param_2 + 0x50) = 0;
    }
  }
  return;
}

