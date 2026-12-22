
void sqlite3RollbackAll(long param_1,undefined4 param_2)

{
  int iVar1;
  undefined8 *puVar2;
  bool bVar3;
  long lVar4;
  code *UNRECOVERED_JUMPTABLE;
  long lVar5;
  bool bVar6;
  
  if (sqlite3Hooks != (code *)0x0) {
    (*sqlite3Hooks)();
  }
  iVar1 = *(int *)(param_1 + 0x28);
  if (iVar1 < 1) {
    if ((*(byte *)(param_1 + 0x2c) & 1) != 0) {
      bVar6 = *(char *)(param_1 + 0xc5) == '\0';
      bVar3 = false;
      goto LAB_00454335;
    }
    callFinaliser(param_1,0x88);
    if (DAT_004db888 != (code *)0x0) {
      (*DAT_004db888)();
      bVar3 = false;
      goto LAB_00454384;
    }
    *(ulong *)(param_1 + 0x30) = *(ulong *)(param_1 + 0x30) & 0xfffffffdfff7ffff;
    UNRECOVERED_JUMPTABLE = *(code **)(param_1 + 0x128);
    *(undefined1 (*) [16])(param_1 + 0x2e8) = (undefined1  [16])0x0;
    if (UNRECOVERED_JUMPTABLE == (code *)0x0) {
      return;
    }
  }
  else {
    lVar5 = *(long *)(param_1 + 0x20);
    lVar4 = lVar5;
    do {
      puVar2 = *(undefined8 **)(lVar4 + 8);
      if (puVar2 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      }
      lVar4 = lVar4 + 0x20;
    } while ((long)iVar1 * 0x20 + lVar5 != lVar4);
    bVar6 = false;
    if ((*(byte *)(param_1 + 0x2c) & 1) != 0) {
      bVar6 = *(char *)(param_1 + 0xc5) == '\0';
    }
    lVar4 = 0;
    bVar3 = false;
    while( true ) {
      lVar5 = *(long *)(lVar5 + 8 + lVar4 * 0x20);
      if (lVar5 != 0) {
        bVar3 = (bool)(bVar3 | *(char *)(lVar5 + 0x10) == '\x02');
        sqlite3BtreeRollback_isra_0(lVar5,param_2,bVar6 ^ 1);
      }
      lVar4 = lVar4 + 1;
      if (*(int *)(param_1 + 0x28) <= (int)lVar4) break;
      lVar5 = *(long *)(param_1 + 0x20);
    }
LAB_00454335:
    callFinaliser(param_1,0x88);
    if (DAT_004db888 != (code *)0x0) {
      (*DAT_004db888)();
    }
    if (bVar6 != false) {
      for (lVar5 = *(long *)(param_1 + 8); lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x10)) {
        *(byte *)(lVar5 + 0xce) = *(byte *)(lVar5 + 0xce) & 0xfc | 1;
      }
      sqlite3ResetAllSchemasOfConnection(param_1);
    }
LAB_00454384:
    *(ulong *)(param_1 + 0x30) = *(ulong *)(param_1 + 0x30) & 0xfffffffdfff7ffff;
    UNRECOVERED_JUMPTABLE = *(code **)(param_1 + 0x128);
    *(undefined1 (*) [16])(param_1 + 0x2e8) = (undefined1  [16])0x0;
    if (UNRECOVERED_JUMPTABLE == (code *)0x0) {
      return;
    }
    if (bVar3) goto LAB_004543ae;
  }
  if (*(char *)(param_1 + 0x61) != '\0') {
    return;
  }
LAB_004543ae:
                    /* WARNING: Could not recover jumptable at 0x004543c3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(param_1 + 0x120));
  return;
}

