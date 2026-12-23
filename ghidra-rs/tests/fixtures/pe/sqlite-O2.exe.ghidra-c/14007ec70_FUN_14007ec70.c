
void FUN_14007ec70(longlong *param_1,undefined4 param_2,undefined4 param_3)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  int iVar6;
  undefined1 *puVar7;
  
  iVar3 = (int)param_1[0x13];
  lVar4 = (longlong)iVar3;
  if (iVar3 < *(int *)((longlong)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar3 + 1;
    lVar5 = param_1[0x12];
    *(undefined8 *)(lVar5 + lVar4 * 0x18) = 0x46;
    *(undefined4 *)(lVar5 + 8 + lVar4 * 0x18) = param_3;
    *(undefined4 *)(lVar5 + 0xc + lVar4 * 0x18) = 0;
    *(undefined8 *)(lVar5 + 0x10 + lVar4 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)param_1,0x46,0,param_3,0);
  }
  iVar3 = (int)param_1[0x13];
  if (iVar3 < *(int *)((longlong)param_1 + 0x9c)) {
    lVar5 = (longlong)iVar3;
    *(int *)(param_1 + 0x13) = iVar3 + 1;
    lVar4 = param_1[0x12];
    *(undefined4 *)(lVar4 + lVar5 * 0x18) = 0x26;
    *(undefined4 *)(lVar4 + 4 + lVar5 * 0x18) = param_2;
    puVar1 = (undefined8 *)(lVar4 + 8 + lVar5 * 0x18);
    *puVar1 = 0;
    puVar1[1] = 0;
  }
  else {
    iVar3 = FUN_1400535b0((longlong)param_1,0x26,param_2,0,0);
  }
  iVar2 = (int)param_1[0x13];
  lVar4 = (longlong)iVar2;
  if (iVar2 < *(int *)((longlong)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar2 + 1;
    lVar5 = param_1[0x12];
    *(undefined4 *)(lVar5 + lVar4 * 0x18) = 0x5c;
    *(undefined4 *)(lVar5 + 4 + lVar4 * 0x18) = param_2;
    *(undefined4 *)(lVar5 + 8 + lVar4 * 0x18) = 0;
    *(undefined4 *)(lVar5 + 0xc + lVar4 * 0x18) = param_3;
    *(undefined8 *)(lVar5 + 0x10 + lVar4 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)param_1,0x5c,param_2,0,param_3);
  }
  iVar2 = (int)param_1[0x13];
  if (0 < (longlong)iVar2) {
    *(undefined2 *)(param_1[0x12] + -0x16 + (longlong)iVar2 * 0x18) = 0x80;
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    iVar6 = iVar2 + -1;
    if (-1 < iVar3) {
      iVar6 = iVar3;
    }
    puVar7 = (undefined1 *)((longlong)iVar6 * 0x18 + param_1[0x12]);
  }
  else {
    puVar7 = &DAT_14011eb68;
  }
  *(int *)(puVar7 + 8) = iVar2;
  return;
}

