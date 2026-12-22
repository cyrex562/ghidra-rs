
void sqlite3ResetAllSchemasOfConnection(long param_1)

{
  ushort *puVar1;
  int iVar2;
  undefined8 *puVar3;
  long lVar4;
  long lVar5;
  
  iVar2 = *(int *)(param_1 + 0x28);
  if (iVar2 < 1) {
LAB_00413420:
    lVar5 = *(long *)(param_1 + 0x240);
    *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xffffffee;
    if (lVar5 != 0) {
      *(undefined8 *)(param_1 + 0x240) = 0;
      for (lVar4 = *(long *)(param_1 + 8); lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x10)) {
        *(byte *)(lVar4 + 0xce) = *(byte *)(lVar4 + 0xce) & 0xfc | 1;
      }
      do {
        lVar4 = *(long *)(lVar5 + 0x28);
        sqlite3VtabUnlock(lVar5);
        lVar5 = lVar4;
      } while (lVar4 != 0);
    }
    if (*(int *)(param_1 + 0x48) == 0) {
      sqlite3CollapseDatabaseArray(param_1);
      return;
    }
    return;
  }
  lVar5 = *(long *)(param_1 + 0x20);
  lVar4 = lVar5;
  do {
    puVar3 = *(undefined8 **)(lVar4 + 8);
    if (puVar3 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar3[1] + 8) = *puVar3;
    }
    lVar4 = lVar4 + 0x20;
  } while (lVar4 != (long)iVar2 * 0x20 + lVar5);
  lVar4 = 0;
  do {
    lVar5 = *(long *)(lVar5 + 0x18 + lVar4 * 0x20);
    if (lVar5 == 0) {
LAB_004133ed:
      if (*(int *)(param_1 + 0x28) <= (int)lVar4 + 1) goto LAB_00413420;
    }
    else {
      if (*(int *)(param_1 + 0x48) != 0) {
        puVar1 = (ushort *)(lVar5 + 0x72);
        *puVar1 = *puVar1 | 8;
        goto LAB_004133ed;
      }
      sqlite3SchemaClear();
      if (*(int *)(param_1 + 0x28) <= (int)lVar4 + 1) goto LAB_00413420;
    }
    lVar4 = lVar4 + 1;
    lVar5 = *(long *)(param_1 + 0x20);
  } while( true );
}

