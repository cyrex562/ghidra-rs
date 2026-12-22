
void sqlite3CodeRowTriggerDirect
               (long *param_1,long *param_2,undefined8 param_3,undefined4 param_4,undefined4 param_5
               ,undefined4 param_6)

{
  int iVar1;
  undefined8 uVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  ushort uVar7;
  
  lVar6 = param_1[2];
  if (lVar6 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar6 = sqlite3VdbeCreate(param_1);
  }
  lVar4 = getRowTrigger(param_1,param_2,param_3,param_5);
  if (lVar4 != 0) {
    uVar7 = 0;
    if (*param_2 != 0) {
      uVar7 = *(byte *)(*param_1 + 0x31) >> 5 & 1 ^ 1;
    }
    uVar2 = *(undefined8 *)(lVar4 + 0x10);
    iVar3 = *(int *)(lVar6 + 0x98);
    iVar1 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar1;
    if (iVar3 < *(int *)(lVar6 + 0x9c)) {
      *(int *)(lVar6 + 0x98) = iVar3 + 1;
      lVar5 = (long)iVar3;
      lVar4 = *(long *)(lVar6 + 0x90);
      *(undefined4 *)(lVar4 + 4 + lVar5 * 0x18) = param_4;
      *(undefined4 *)(lVar4 + 8 + lVar5 * 0x18) = param_6;
      *(int *)(lVar4 + 0xc + lVar5 * 0x18) = iVar1;
      *(undefined8 *)(lVar4 + 0x10 + lVar5 * 0x18) = 0;
      *(undefined4 *)(lVar4 + lVar5 * 0x18) = 0x2f;
    }
    else {
      iVar3 = growOp3(lVar6,0x2f,param_4,param_6);
    }
    sqlite3VdbeChangeP4(lVar6,iVar3,uVar2,0xfffffffc);
    if (0 < *(int *)(lVar6 + 0x98)) {
      *(ushort *)(*(long *)(lVar6 + 0x90) + ((long)*(int *)(lVar6 + 0x98) * 3 + -3) * 8 + 2) = uVar7
      ;
    }
  }
  return;
}

