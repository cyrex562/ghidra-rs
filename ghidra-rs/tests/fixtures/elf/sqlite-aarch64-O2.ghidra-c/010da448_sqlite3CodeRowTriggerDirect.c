
void sqlite3CodeRowTriggerDirect
               (long *param_1,long *param_2,undefined8 param_3,undefined4 param_4,int param_5,
               undefined4 param_6)

{
  int iVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  ushort uVar5;
  
  lVar4 = param_1[2];
  if (lVar4 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar4 = sqlite3VdbeCreate(param_1);
  }
  plVar2 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar2 = (long *)param_1[0x14];
  }
  for (plVar2 = (long *)plVar2[0x2e]; plVar2 != (long *)0x0; plVar2 = (long *)plVar2[1]) {
    if (((long *)*plVar2 == param_2) && ((int)plVar2[3] == param_5)) goto LAB_010da4fc;
  }
  plVar2 = (long *)codeRowTrigger(param_1,param_2,param_3,param_5);
  if (plVar2 != (long *)0x0) {
LAB_010da4fc:
    if (*param_2 == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = (ushort)((*(byte *)(*param_1 + 0x31) & 0x20) == 0);
    }
    lVar3 = plVar2[2];
    iVar1 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar1;
    sqlite3VdbeAddOp4(lVar4,0x2f,param_4,param_6,iVar1,lVar3,0xfffffffc);
    if (0 < (int)*(uint *)(lVar4 + 0x98)) {
      *(ushort *)(*(long *)(lVar4 + 0x90) + (ulong)*(uint *)(lVar4 + 0x98) * 0x18 + -0x16) = uVar5;
    }
  }
  return;
}

