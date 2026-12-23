
undefined8 * sqlite3ExprAnd(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined4 uVar1;
  undefined8 uVar2;
  int iVar3;
  undefined8 *puVar4;
  int *piVar5;
  undefined8 uVar6;
  int local_14;
  
  if (param_2 == (undefined8 *)0x0) {
    return param_3;
  }
  if (param_3 == (undefined8 *)0x0) {
    return param_2;
  }
  uVar6 = *param_1;
  if ((((*(uint *)((long)param_2 + 4) & 0x20000001) != 0x20000000) &&
      ((*(uint *)((long)param_3 + 4) & 0x20000001) != 0x20000000)) ||
     (1 < *(byte *)((long)param_1 + 0x10c))) {
    puVar4 = (undefined8 *)sqlite3PExpr(param_1,0x2c,param_2,param_3);
    return puVar4;
  }
  piVar5 = (int *)param_1[0xb];
  if (piVar5 == (int *)0x0) {
    piVar5 = (int *)sqlite3ExprListAppendNew(uVar6,param_2);
LAB_01094d34:
    param_1[0xb] = piVar5;
    if (piVar5 == (int *)0x0) {
      piVar5 = (int *)sqlite3ExprListAppendNew(*param_1,param_3);
      goto LAB_01094d94;
    }
  }
  else {
    iVar3 = *piVar5;
    if (piVar5[1] <= iVar3) {
      piVar5 = (int *)sqlite3ExprListAppendGrow(uVar6,piVar5,param_2);
      goto LAB_01094d34;
    }
    *piVar5 = iVar3 + 1;
    (piVar5 + (long)iVar3 * 6 + 4)[0] = 0;
    (piVar5 + (long)iVar3 * 6 + 4)[1] = 0;
    (piVar5 + (long)iVar3 * 6 + 6)[0] = 0;
    (piVar5 + (long)iVar3 * 6 + 6)[1] = 0;
    *(undefined8 **)(piVar5 + (long)iVar3 * 6 + 2) = param_2;
    param_1[0xb] = piVar5;
  }
  iVar3 = *piVar5;
  if (iVar3 < piVar5[1]) {
    *piVar5 = iVar3 + 1;
    (piVar5 + (long)iVar3 * 6 + 4)[0] = 0;
    (piVar5 + (long)iVar3 * 6 + 4)[1] = 0;
    (piVar5 + (long)iVar3 * 6 + 6)[0] = 0;
    (piVar5 + (long)iVar3 * 6 + 6)[1] = 0;
    *(undefined8 **)(piVar5 + (long)iVar3 * 6 + 2) = param_3;
  }
  else {
    piVar5 = (int *)sqlite3ExprListAppendGrow(*param_1);
  }
LAB_01094d94:
  param_1[0xb] = piVar5;
  local_14 = 0;
  iVar3 = sqlite3GetInt32("0",&local_14);
  uVar2 = 0x4a;
  if (iVar3 != 0) {
    uVar2 = 0x48;
  }
  puVar4 = (undefined8 *)sqlite3DbMallocRawNN(uVar6,uVar2);
  if (puVar4 != (undefined8 *)0x0) {
    puVar4[8] = 0;
    puVar4[1] = 0;
    *puVar4 = 0;
    puVar4[3] = 0;
    puVar4[2] = 0;
    *(undefined1 *)puVar4 = 0x9a;
    puVar4[5] = 0;
    puVar4[4] = 0;
    puVar4[7] = 0;
    puVar4[6] = 0;
    *(undefined2 *)((long)puVar4 + 0x32) = 0xffff;
    if (iVar3 == 0) {
      *(undefined2 *)(puVar4 + 9) = 0x30;
      puVar4[1] = puVar4 + 9;
    }
    else {
      uVar1 = 0x20800400;
      if (local_14 != 0) {
        uVar1 = 0x10800400;
      }
      *(undefined4 *)((long)puVar4 + 4) = uVar1;
      *(int *)(puVar4 + 1) = local_14;
    }
    *(undefined4 *)(puVar4 + 5) = 1;
  }
  return puVar4;
}

