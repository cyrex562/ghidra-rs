
void sqlite3RollbackAll(long param_1,undefined4 param_2)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  undefined8 *puVar7;
  ulong uVar8;
  undefined8 *puVar9;
  long lVar10;
  
  if (sqlite3Hooks_0 != (code *)0x0) {
    (*sqlite3Hooks_0)();
  }
  uVar1 = *(uint *)(param_1 + 0x28);
  uVar5 = (ulong)uVar1;
  if (0 < (int)uVar1) {
    puVar7 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
    uVar8 = uVar5;
    do {
      puVar9 = (undefined8 *)*puVar7;
      if (puVar9 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar9[1] + 8) = *puVar9;
      }
      uVar8 = uVar8 - 1;
      puVar7 = puVar7 + 4;
    } while (uVar8 != 0);
  }
  if ((*(byte *)(param_1 + 0x2c) & 1) == 0) {
    bVar3 = false;
  }
  else {
    bVar3 = *(char *)(param_1 + 0xc5) == '\0';
  }
  if ((int)uVar1 < 1) {
    bVar2 = true;
  }
  else {
    lVar6 = 0;
    bVar2 = false;
    lVar10 = 8;
    do {
      lVar4 = *(long *)(*(long *)(param_1 + 0x20) + lVar10);
      if (lVar4 != 0) {
        if (*(char *)(lVar4 + 0x10) == '\x02') {
          bVar2 = true;
        }
        sqlite3BtreeRollback(lVar4,param_2,bVar3 ^ 1);
        uVar5 = (ulong)*(uint *)(param_1 + 0x28);
      }
      lVar6 = lVar6 + 1;
      lVar10 = lVar10 + 0x20;
    } while (lVar6 < (int)uVar5);
    bVar2 = !bVar2;
  }
  callFinaliser(param_1,0x88);
  if (sqlite3Hooks_1 != (code *)0x0) {
    (*sqlite3Hooks_1)();
  }
  if (bVar3 != false) {
    for (lVar6 = *(long *)(param_1 + 8); lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x10)) {
      *(ushort *)(lVar6 + 0xce) = *(ushort *)(lVar6 + 0xce) & 0xfffc | 1;
    }
    sqlite3ResetAllSchemasOfConnection(param_1);
  }
  *(ulong *)(param_1 + 0x30) = *(ulong *)(param_1 + 0x30) & 0xfffffffdfff7ffff;
  *(undefined8 *)(param_1 + 0x2f0) = 0;
  *(undefined8 *)(param_1 + 0x2e8) = 0;
  if ((*(code **)(param_1 + 0x128) == (code *)0x0) ||
     ((bVar2 && (*(char *)(param_1 + 0x61) != '\0')))) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x0105fcac. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(param_1 + 0x128))(*(undefined8 *)(param_1 + 0x120));
  return;
}

