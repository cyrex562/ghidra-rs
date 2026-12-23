
undefined8 havingToWhereExprCb(ulong *param_1,ulong *param_2)

{
  undefined4 uVar1;
  int iVar2;
  ulong *puVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  ulong uVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  ulong uVar10;
  ulong uVar11;
  ulong uVar12;
  ulong local_90;
  code *pcStack_88;
  ulong local_80;
  ulong uStack_78;
  undefined8 local_70;
  ulong uStack_68;
  ulong local_60;
  ulong uStack_58;
  ulong local_50;
  
  if ((char)*param_2 == ',') {
    return 0;
  }
  uVar6 = param_1[5];
  local_70._0_6_ = CONCAT24(1,(undefined4)local_70);
  local_90 = *param_1;
  uStack_68 = *(undefined8 *)(uVar6 + 0x38);
  pcStack_88 = exprNodeIsConstantOrGroupBy;
  local_80 = 0;
  walkExpr(&local_90);
  if (((local_70._4_2_ != 0) && ((*param_2 & 0x2000000100000000) != 0x2000000000000000)) &&
     (param_2[7] == 0)) {
    uVar5 = *(undefined8 *)*param_1;
    local_90 = local_90 & 0xffffffff00000000;
    iVar2 = sqlite3GetInt32("1",&local_90);
    uVar4 = 0x4a;
    if (iVar2 != 0) {
      uVar4 = 0x48;
    }
    puVar3 = (ulong *)sqlite3DbMallocRawNN(uVar5,uVar4);
    if (puVar3 != (ulong *)0x0) {
      puVar3[8] = 0;
      puVar3[1] = 0;
      *puVar3 = 0;
      puVar3[3] = 0;
      puVar3[2] = 0;
      *(undefined1 *)puVar3 = 0x9a;
      puVar3[5] = 0;
      puVar3[4] = 0;
      puVar3[7] = 0;
      puVar3[6] = 0;
      *(undefined2 *)((long)puVar3 + 0x32) = 0xffff;
      if (iVar2 == 0) {
        *(undefined2 *)(puVar3 + 9) = 0x31;
        puVar3[1] = (ulong)(puVar3 + 9);
      }
      else {
        uVar1 = 0x20800400;
        if ((int)local_90 != 0) {
          uVar1 = 0x10800400;
        }
        *(undefined4 *)((long)puVar3 + 4) = uVar1;
        *(int *)(puVar3 + 1) = (int)local_90;
      }
      uStack_78 = puVar3[3];
      local_80 = puVar3[2];
      *(undefined4 *)(puVar3 + 5) = 1;
      uVar4 = *(undefined8 *)(uVar6 + 0x30);
      uVar7 = *param_2;
      uStack_68 = puVar3[5];
      local_70 = puVar3[4];
      uStack_58 = puVar3[7];
      local_60 = puVar3[6];
      local_50 = puVar3[8];
      pcStack_88 = (code *)puVar3[1];
      local_90 = *puVar3;
      puVar3[1] = param_2[1];
      *puVar3 = uVar7;
      uVar10 = param_2[5];
      uVar9 = param_2[4];
      uVar8 = param_2[7];
      uVar7 = param_2[6];
      uVar12 = param_2[3];
      uVar11 = param_2[2];
      puVar3[8] = param_2[8];
      puVar3[5] = uVar10;
      puVar3[4] = uVar9;
      puVar3[7] = uVar8;
      puVar3[6] = uVar7;
      puVar3[3] = uVar12;
      puVar3[2] = uVar11;
      param_2[8] = local_50;
      param_2[5] = uStack_68;
      param_2[4] = local_70;
      param_2[7] = uStack_58;
      param_2[6] = local_60;
      param_2[1] = (ulong)pcStack_88;
      *param_2 = local_90;
      param_2[3] = uStack_78;
      param_2[2] = local_80;
      uVar4 = sqlite3ExprAnd(*param_1,uVar4);
      *(undefined8 *)(uVar6 + 0x30) = uVar4;
      *(undefined2 *)((long)param_1 + 0x24) = 1;
    }
  }
  return 1;
}

