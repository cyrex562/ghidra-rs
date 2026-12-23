
void FUN_1400acc90(ulonglong *param_1,uint *param_2,undefined4 param_3,undefined4 param_4,
                  undefined4 param_5)

{
  uint uVar1;
  longlong *plVar2;
  int *piVar3;
  longlong lVar4;
  longlong lVar5;
  undefined1 uVar6;
  int iVar7;
  int iVar8;
  
  plVar2 = (longlong *)param_1[2];
  if (plVar2 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar2 = FUN_1400119b0((longlong *)param_1);
  }
  if (param_2 == (uint *)0x0) {
    iVar8 = (int)plVar2[0x13];
    lVar4 = (longlong)iVar8;
    if (*(int *)((longlong)plVar2 + 0x9c) <= iVar8) {
      iVar8 = 0;
      uVar6 = 0xb;
      param_3 = 0;
      param_4 = param_5;
      goto LAB_1400ace97;
    }
    *(int *)(plVar2 + 0x13) = iVar8 + 1;
    lVar5 = plVar2[0x12];
    *(undefined8 *)(lVar5 + lVar4 * 0x18) = 0xb;
    *(undefined4 *)(lVar5 + 8 + lVar4 * 0x18) = param_5;
    *(undefined4 *)(lVar5 + 0xc + lVar4 * 0x18) = 0;
  }
  else {
    uVar1 = *param_2;
    piVar3 = (int *)FUN_140091270(param_1,param_2,0,0);
    iVar8 = (int)plVar2[0x13];
    lVar4 = (longlong)iVar8;
    if (iVar8 < *(int *)((longlong)plVar2 + 0x9c)) {
      *(int *)(plVar2 + 0x13) = iVar8 + 1;
      lVar5 = plVar2[0x12];
      *(undefined4 *)(lVar5 + lVar4 * 0x18) = 0x58;
      *(undefined4 *)(lVar5 + 4 + lVar4 * 0x18) = param_4;
      *(undefined4 *)(lVar5 + 8 + lVar4 * 0x18) = param_3;
      *(uint *)(lVar5 + 0xc + lVar4 * 0x18) = uVar1;
      *(undefined8 *)(lVar5 + 0x10 + lVar4 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar2,0x58,param_4,param_3,uVar1);
    }
    if (*(char *)(*plVar2 + 99) == '\0') {
      lVar4 = plVar2[0x12];
      lVar5 = plVar2[0x13];
      *(undefined1 *)(lVar4 + -0x17 + (longlong)(int)lVar5 * 0x18) = 0xf7;
      *(int **)(lVar4 + -8 + (longlong)(int)lVar5 * 0x18) = piVar3;
    }
    else if (*(longlong *)(*plVar2 + 0x300) == 0) {
      FUN_14002fee0(piVar3);
    }
    iVar8 = (int)plVar2[0x13];
    lVar4 = (longlong)iVar8;
    iVar7 = iVar8 + 1;
    if (iVar8 < *(int *)((longlong)plVar2 + 0x9c)) {
      *(int *)(plVar2 + 0x13) = iVar7;
      lVar5 = plVar2[0x12];
      *(undefined4 *)(lVar5 + lVar4 * 0x18) = 0x10;
      *(int *)(lVar5 + 4 + lVar4 * 0x18) = iVar7;
      *(undefined4 *)(lVar5 + 8 + lVar4 * 0x18) = param_5;
      *(int *)(lVar5 + 0xc + lVar4 * 0x18) = iVar7;
      *(undefined8 *)(lVar5 + 0x10 + lVar4 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar2,0x10,iVar7,param_5,iVar7);
    }
    iVar8 = uVar1 - 1;
    iVar7 = (int)plVar2[0x13];
    lVar4 = (longlong)iVar7;
    if (*(int *)((longlong)plVar2 + 0x9c) <= iVar7) {
      uVar6 = 0x4e;
LAB_1400ace97:
      FUN_1400535b0((longlong)plVar2,uVar6,param_3,param_4,iVar8);
      return;
    }
    *(int *)(plVar2 + 0x13) = iVar7 + 1;
    lVar5 = plVar2[0x12];
    *(undefined4 *)(lVar5 + lVar4 * 0x18) = 0x4e;
    *(undefined4 *)(lVar5 + 4 + lVar4 * 0x18) = param_3;
    *(undefined4 *)(lVar5 + 8 + lVar4 * 0x18) = param_4;
    *(int *)(lVar5 + 0xc + lVar4 * 0x18) = iVar8;
  }
  *(undefined8 *)(lVar5 + 0x10 + lVar4 * 0x18) = 0;
  return;
}

