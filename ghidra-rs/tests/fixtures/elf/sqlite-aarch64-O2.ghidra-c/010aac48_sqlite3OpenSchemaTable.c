
void sqlite3OpenSchemaTable(long *param_1,uint param_2)

{
  int iVar1;
  undefined4 *puVar2;
  long lVar3;
  long *plVar4;
  ulong uVar5;
  
  plVar4 = (long *)param_1[2];
  uVar5 = (ulong)param_2;
  if (plVar4 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar4 = (long *)sqlite3VdbeCreate(param_1);
  }
  if ((param_2 != 1) &&
     (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + uVar5 * 0x20 + 8) + 0x11) != '\0')) {
    lockTable(param_1,uVar5,1,1,"sqlite_master");
  }
  iVar1 = (int)plVar4[0x13];
  if (iVar1 < *(int *)((long)plVar4 + 0x9c)) {
    puVar2 = (undefined4 *)(plVar4[0x12] + (long)iVar1 * 0x18);
    *(int *)(plVar4 + 0x13) = iVar1 + 1;
    *puVar2 = 0x65;
    *(undefined8 *)(puVar2 + 1) = 0x100000000;
    puVar2[3] = param_2;
    *(undefined8 *)(puVar2 + 4) = 0;
  }
  else {
    iVar1 = growOp3(plVar4,0x65,0,1,uVar5);
  }
  if (*(char *)(*plVar4 + 99) == '\0') {
    lVar3 = plVar4[0x12] + (long)iVar1 * 0x18;
    *(undefined1 *)(lVar3 + 1) = 0xfd;
    *(undefined4 *)(lVar3 + 0x10) = 5;
    iVar1 = *(int *)((long)param_1 + 0x34);
  }
  else {
    iVar1 = *(int *)((long)param_1 + 0x34);
  }
  if (iVar1 == 0) {
    *(undefined4 *)((long)param_1 + 0x34) = 1;
  }
  return;
}

