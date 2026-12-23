
void renameParseCleanup(long *param_1)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  
  lVar4 = param_1[2];
  lVar3 = *param_1;
  if (lVar4 != 0) {
    if ((*(int *)(lVar4 + 0x24) == 0x319c2973) || (*(int *)(lVar4 + 0x24) == 0x2df20da3)) {
      sqlite3VdbeReset(lVar4);
    }
    sqlite3VdbeDelete(lVar4);
  }
  lVar4 = param_1[0x27];
  if ((lVar4 != 0) &&
     (((lVar3 != 0 && (*(long *)(lVar3 + 0x2f8) != 0)) ||
      (iVar1 = *(int *)(lVar4 + 0x2c) + -1, *(int *)(lVar4 + 0x2c) = iVar1, iVar1 == 0)))) {
    deleteTable(lVar3);
  }
  while (param_1[0x28] != 0) {
    param_1[0x28] = *(long *)(param_1[0x28] + 0x28);
    sqlite3FreeIndex(lVar3);
  }
  sqlite3DeleteTrigger(lVar3,param_1[0x29]);
  puVar5 = (undefined8 *)param_1[1];
  if (puVar5 == (undefined8 *)0x0) goto LAB_010efdd0;
  if (lVar3 != 0) {
    if (*(long *)(lVar3 + 0x2f8) != 0) {
      measureAllocationSize(lVar3,puVar5);
      goto LAB_010efdd0;
    }
    if (puVar5 < *(undefined8 **)(lVar3 + 0x1e8)) {
      if (*(undefined8 **)(lVar3 + 0x1d8) <= puVar5) {
        uVar2 = *(undefined8 *)(lVar3 + 0x1d0);
        *(undefined8 **)(lVar3 + 0x1d0) = puVar5;
        *puVar5 = uVar2;
        goto LAB_010efdd0;
      }
      if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar5) {
        uVar2 = *(undefined8 *)(lVar3 + 0x1c0);
        *(undefined8 **)(lVar3 + 0x1c0) = puVar5;
        *puVar5 = uVar2;
        goto LAB_010efdd0;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar5);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar5);
LAB_010efdd0:
  puVar5 = (undefined8 *)param_1[0x31];
joined_r0x010efdd4:
  if (puVar5 == (undefined8 *)0x0) {
    sqlite3ParserReset(param_1);
    return;
  }
  puVar6 = (undefined8 *)puVar5[3];
  if (lVar3 != 0) {
    if (*(long *)(lVar3 + 0x2f8) != 0) {
      measureAllocationSize(lVar3,puVar5);
      puVar5 = puVar6;
      goto joined_r0x010efdd4;
    }
    if (puVar5 < *(undefined8 **)(lVar3 + 0x1e8)) {
      if (puVar5 < *(undefined8 **)(lVar3 + 0x1d8)) {
        if (puVar5 < *(undefined8 **)(lVar3 + 0x1e0)) goto LAB_010efe38;
        uVar2 = *(undefined8 *)(lVar3 + 0x1c0);
        *(undefined8 **)(lVar3 + 0x1c0) = puVar5;
        *puVar5 = uVar2;
        puVar5 = puVar6;
      }
      else {
        uVar2 = *(undefined8 *)(lVar3 + 0x1d0);
        *(undefined8 **)(lVar3 + 0x1d0) = puVar5;
        *puVar5 = uVar2;
        puVar5 = puVar6;
      }
      goto joined_r0x010efdd4;
    }
  }
LAB_010efe38:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar5);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar5);
  puVar5 = puVar6;
  goto joined_r0x010efdd4;
}

