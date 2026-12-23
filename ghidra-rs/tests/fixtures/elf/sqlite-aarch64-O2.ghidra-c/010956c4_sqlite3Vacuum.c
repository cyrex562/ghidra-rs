
void sqlite3Vacuum(long *param_1,long param_2,long param_3)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  int iVar6;
  undefined1 uVar7;
  undefined4 *puVar8;
  undefined1 *puVar9;
  long *plVar10;
  ulong uVar11;
  long *local_128;
  undefined8 *puStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  long *local_70;
  code *pcStack_68;
  code *local_60;
  undefined8 uStack_58;
  long **local_48;
  
  plVar10 = (long *)param_1[2];
  if (plVar10 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar10 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar10 == (long *)0x0) goto LAB_01095724;
  }
  if ((int)param_1[6] != 0) goto LAB_01095724;
  if (param_2 == 0) {
    uVar11 = 0;
  }
  else {
    lVar5 = *param_1;
    if (*(int *)(param_2 + 8) == 0) {
      uVar11 = (ulong)*(byte *)(lVar5 + 0xc4);
    }
    else {
      if (*(char *)(lVar5 + 0xc5) != '\0') {
        sqlite3ErrorMsg(param_1,"corrupt database");
        goto LAB_01095724;
      }
      uVar3 = sqlite3FindDb(lVar5,param_2);
      uVar11 = (ulong)uVar3;
      if ((int)uVar3 < 0) {
        sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
        goto LAB_01095724;
      }
    }
    if ((int)uVar11 == 1) goto LAB_01095724;
  }
  if (param_3 == 0) {
LAB_0109587c:
    iVar6 = 0;
  }
  else {
    local_f8 = 0;
    local_80 = 0;
    uStack_98 = 0;
    local_a0 = 0;
    uStack_88 = 0;
    uStack_90 = 0;
    puStack_120 = &local_f0;
    local_108 = 0;
    uStack_100 = 0x10000;
    iVar6 = *(int *)((long)param_1 + 0x114) + *(int *)(param_3 + 0x28);
    *(int *)((long)param_1 + 0x114) = iVar6;
    uStack_110 = 0;
    local_118 = 0;
    local_48 = &local_128;
    uStack_e8 = 0;
    local_f0 = 0;
    uStack_d8 = 0;
    uStack_e0 = 0;
    uStack_c8 = 0;
    local_d0 = 0;
    uStack_b8 = 0;
    uStack_c0 = 0;
    uStack_a8 = 0;
    local_b0 = 0;
    pcStack_68 = resolveExprStep;
    local_60 = resolveSelectStep;
    uStack_58 = 0;
    local_128 = param_1;
    local_70 = param_1;
    if (*(int *)(*param_1 + 0x94) < iVar6) {
      sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      goto LAB_0109587c;
    }
    walkExpr(&local_70,param_3);
    uVar3 = *(uint *)(param_3 + 4);
    *(int *)((long)local_70 + 0x114) = *(int *)((long)local_70 + 0x114) - *(int *)(param_3 + 0x28);
    *(uint *)(param_3 + 4) = uVar3 | (uint)uStack_100 & 0x8010;
    if ((0 < local_108._4_4_) || (0 < (int)local_70[6])) goto LAB_0109587c;
    iVar6 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar6;
    if ((param_1[2] != 0) && (iVar4 = sqlite3ExprCodeTarget(param_1,param_3,iVar6), iVar4 != iVar6))
    {
      lVar5 = param_1[2];
      iVar1 = *(int *)(lVar5 + 0x98);
      uVar7 = 0x4e;
      if ((*(byte *)(param_3 + 6) & 0x20) == 0) {
        uVar7 = 0x4f;
      }
      if (iVar1 < *(int *)(lVar5 + 0x9c)) {
        puVar9 = (undefined1 *)(*(long *)(lVar5 + 0x90) + (long)iVar1 * 0x18);
        *(int *)(lVar5 + 0x98) = iVar1 + 1;
        *puVar9 = uVar7;
        *(undefined2 *)(puVar9 + 2) = 0;
        *(int *)(puVar9 + 4) = iVar4;
        *(int *)(puVar9 + 8) = iVar6;
        *(undefined4 *)(puVar9 + 0xc) = 0;
        *(undefined8 *)(puVar9 + 0x10) = 0;
        puVar9[1] = 0;
      }
      else {
        growOp3();
      }
    }
  }
  iVar4 = (int)plVar10[0x13];
  uVar3 = (uint)uVar11;
  if (iVar4 < *(int *)((long)plVar10 + 0x9c)) {
    puVar8 = (undefined4 *)(plVar10[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar10 + 0x13) = iVar4 + 1;
    *puVar8 = 8;
    puVar8[1] = uVar3;
    puVar8[2] = iVar6;
    puVar8[3] = 0;
    *(undefined8 *)(puVar8 + 4) = 0;
  }
  else {
    growOp3(plVar10,8,uVar11,iVar6,0);
  }
  uVar2 = 1 << (ulong)(uVar3 & 0x1f);
  *(uint *)(plVar10 + 0x1a) = *(uint *)(plVar10 + 0x1a) | uVar2;
  if ((uVar3 != 1) &&
     (*(char *)(*(long *)(*(long *)(*plVar10 + 0x20) + uVar11 * 0x20 + 8) + 0x11) != '\0')) {
    *(uint *)((long)plVar10 + 0xd4) = *(uint *)((long)plVar10 + 0xd4) | uVar2;
  }
LAB_01095724:
  if (param_3 != 0) {
    sqlite3ExprDeleteNN(*param_1,param_3);
  }
  return;
}

