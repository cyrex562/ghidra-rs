
void sqlite3ForceNotReadOnly(long *param_1)

{
  int iVar1;
  int iVar2;
  long lVar3;
  undefined8 *puVar4;
  long *plVar5;
  
  plVar5 = (long *)param_1[2];
  iVar1 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar1;
  if (plVar5 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar5 = (long *)sqlite3VdbeCreate();
    if (plVar5 == (long *)0x0) {
      return;
    }
  }
  iVar2 = (int)plVar5[0x13];
  if (iVar2 < *(int *)((long)plVar5 + 0x9c)) {
    puVar4 = (undefined8 *)(plVar5[0x12] + (long)iVar2 * 0x18);
    *(int *)(plVar5 + 0x13) = iVar2 + 1;
    *puVar4 = 7;
    *(int *)(puVar4 + 1) = iVar1;
    *(undefined4 *)((long)puVar4 + 0xc) = 0xffffffff;
    puVar4[2] = 0;
  }
  else {
    growOp3(plVar5,7,0,iVar1,0xffffffff);
  }
  lVar3 = *(long *)(*plVar5 + 0x20);
  *(uint *)(plVar5 + 0x1a) = *(uint *)(plVar5 + 0x1a) | 1;
  if (*(char *)(*(long *)(lVar3 + 8) + 0x11) != '\0') {
    *(uint *)((long)plVar5 + 0xd4) = *(uint *)((long)plVar5 + 0xd4) | 1;
  }
  return;
}

