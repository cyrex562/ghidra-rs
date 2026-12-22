
void sqlite3ForceNotReadOnly(long *param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  int iVar5;
  
  iVar5 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar5;
  plVar4 = (long *)param_1[2];
  if (plVar4 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar4 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar4 == (long *)0x0) {
      return;
    }
    iVar1 = (int)plVar4[0x13];
    if (iVar1 < *(int *)((long)plVar4 + 0x9c)) goto LAB_0041f8cc;
  }
  else {
    iVar1 = (int)plVar4[0x13];
    if (iVar1 < *(int *)((long)plVar4 + 0x9c)) {
LAB_0041f8cc:
      lVar3 = (long)iVar1;
      *(int *)(plVar4 + 0x13) = iVar1 + 1;
      lVar2 = plVar4[0x12];
      *(int *)(lVar2 + 8 + lVar3 * 0x18) = iVar5;
      *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = 0xffffffff;
      *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
      *(undefined8 *)(lVar2 + lVar3 * 0x18) = 7;
      goto LAB_0041f8fd;
    }
  }
  growOp3(plVar4,7,0,iVar5,0xffffffff);
LAB_0041f8fd:
  *(uint *)(plVar4 + 0x1a) = *(uint *)(plVar4 + 0x1a) | 1;
  if (*(char *)(*(long *)(*(long *)(*plVar4 + 0x20) + 8) + 0x11) != '\0') {
    *(uint *)((long)plVar4 + 0xd4) = *(uint *)((long)plVar4 + 0xd4) | 1;
  }
  return;
}

