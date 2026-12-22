
void sqlite3SetHasNullFlag(long *param_1,uint param_2,undefined4 param_3)

{
  int iVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  undefined1 *puVar5;
  ulong uVar6;
  
  uVar6 = (ulong)param_2;
  sqlite3VdbeAddOp3(param_1,0x46,0,param_3,0);
  iVar3 = (int)param_1[0x13];
  if (iVar3 < *(int *)((long)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar3 + 1;
    lVar4 = (long)iVar3;
    lVar2 = param_1[0x12];
    *(undefined4 *)(lVar2 + 0xc + lVar4 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar4 * 0x18) = 0;
    *(undefined4 *)(lVar2 + lVar4 * 0x18) = 0x26;
    *(ulong *)(lVar2 + 4 + lVar4 * 0x18) = uVar6;
  }
  else {
    iVar3 = growOp3(param_1,0x26,uVar6,0,0);
  }
  sqlite3VdbeAddOp3(param_1,0x5c,uVar6,0,param_3);
  iVar1 = (int)param_1[0x13];
  if (0 < iVar1) {
    *(undefined2 *)(param_1[0x12] + ((long)iVar1 * 3 + -3) * 8 + 2) = 0x80;
  }
  if (iVar3 < 0) {
    iVar3 = iVar1 + -1;
  }
  puVar5 = &dummy_68;
  if (*(char *)(*param_1 + 99) == '\0') {
    puVar5 = (undefined1 *)(param_1[0x12] + (long)iVar3 * 0x18);
  }
  *(int *)(puVar5 + 8) = iVar1;
  return;
}

