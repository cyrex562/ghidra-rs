
void windowIfNewPeer(long *param_1,int *param_2,undefined4 param_3,undefined4 param_4,
                    undefined4 param_5)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  int iVar4;
  long lVar5;
  undefined4 *puVar6;
  undefined8 *puVar7;
  long *plVar8;
  
  plVar8 = (long *)param_1[2];
  if (plVar8 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar8 = (long *)sqlite3VdbeCreate();
  }
  if (param_2 == (int *)0x0) {
    iVar4 = (int)plVar8[0x13];
    if (*(int *)((long)plVar8 + 0x9c) <= iVar4) {
      uVar3 = 0xb;
      param_3 = 0;
      iVar4 = 0;
      goto LAB_010d35fc;
    }
    puVar7 = (undefined8 *)(plVar8[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar8 + 0x13) = iVar4 + 1;
    *puVar7 = 0xb;
    *(undefined4 *)(puVar7 + 1) = param_5;
    *(undefined4 *)((long)puVar7 + 0xc) = 0;
  }
  else {
    iVar4 = *param_2;
    uVar3 = sqlite3KeyInfoFromExprList(param_1,param_2,0,0);
    iVar1 = (int)plVar8[0x13];
    if (iVar1 < *(int *)((long)plVar8 + 0x9c)) {
      puVar6 = (undefined4 *)(plVar8[0x12] + (long)iVar1 * 0x18);
      *(int *)(plVar8 + 0x13) = iVar1 + 1;
      *puVar6 = 0x58;
      puVar6[1] = param_4;
      puVar6[2] = param_3;
      puVar6[3] = iVar4;
      *(undefined8 *)(puVar6 + 4) = 0;
    }
    else {
      growOp3(plVar8,0x58,param_4,param_3,iVar4);
    }
    if (*(char *)(*plVar8 + 99) == '\0') {
      lVar5 = plVar8[0x12] + (long)(int)plVar8[0x13] * 0x18;
      *(undefined1 *)(lVar5 + -0x17) = 0xf7;
      *(undefined8 *)(lVar5 + -8) = uVar3;
    }
    else if (*(long *)(*plVar8 + 0x2f8) == 0) {
      sqlite3KeyInfoUnref(uVar3);
    }
    iVar2 = (int)plVar8[0x13];
    iVar1 = iVar2 + 1;
    if (iVar2 < *(int *)((long)plVar8 + 0x9c)) {
      *(int *)(plVar8 + 0x13) = iVar1;
      puVar6 = (undefined4 *)(plVar8[0x12] + (long)iVar2 * 0x18);
      *puVar6 = 0x10;
      puVar6[1] = iVar1;
      puVar6[2] = param_5;
      puVar6[3] = iVar1;
      *(undefined8 *)(puVar6 + 4) = 0;
    }
    else {
      growOp3(plVar8,0x10,iVar1,param_5,iVar1);
    }
    iVar1 = (int)plVar8[0x13];
    iVar4 = iVar4 + -1;
    if (*(int *)((long)plVar8 + 0x9c) <= iVar1) {
      uVar3 = 0x4e;
      param_5 = param_4;
LAB_010d35fc:
      growOp3(plVar8,uVar3,param_3,param_5,iVar4);
      return;
    }
    puVar7 = (undefined8 *)(plVar8[0x12] + (long)iVar1 * 0x18);
    *(int *)(plVar8 + 0x13) = iVar1 + 1;
    *(undefined4 *)puVar7 = 0x4e;
    *(undefined4 *)((long)puVar7 + 4) = param_3;
    *(undefined4 *)(puVar7 + 1) = param_4;
    *(int *)((long)puVar7 + 0xc) = iVar4;
  }
  puVar7[2] = 0;
  return;
}

