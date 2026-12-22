
undefined8 sqlite3WindowRewrite(long *param_1,long param_2)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  int *piVar5;
  uint uVar6;
  int iVar7;
  undefined4 uVar8;
  undefined8 uVar9;
  int *piVar10;
  undefined4 *puVar11;
  long lVar12;
  long lVar13;
  undefined8 *puVar14;
  long *plVar15;
  undefined8 uVar16;
  int iVar17;
  long in_FS_OFFSET;
  undefined8 *local_150;
  uint local_10c;
  long local_108;
  long local_d8;
  undefined8 uStack_d0;
  undefined4 *local_c8;
  undefined8 *local_c0;
  undefined8 local_b8;
  undefined1 local_a8 [16];
  code *pcStack_98;
  code *local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  long *local_78;
  code *local_70;
  code *pcStack_68;
  undefined1 local_60 [16];
  long *local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar12 = *(long *)(param_2 + 0x70);
  if (((lVar12 == 0) || (*(long *)(param_2 + 0x50) != 0)) ||
     (local_10c = *(uint *)(param_2 + 4), (local_10c & 0x100000) != 0)) {
LAB_0044f9d5:
    uVar16 = 0;
  }
  else {
    local_108 = param_1[2];
    if (local_108 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      local_108 = sqlite3VdbeCreate(param_1);
      lVar12 = *(long *)(param_2 + 0x70);
      local_10c = *(uint *)(param_2 + 4);
    }
    uVar16 = *(undefined8 *)(param_2 + 0x28);
    lVar1 = *param_1;
    uVar2 = *(undefined8 *)(param_2 + 0x30);
    uVar3 = *(undefined8 *)(param_2 + 0x38);
    uVar4 = *(undefined8 *)(param_2 + 0x40);
    local_150 = (undefined8 *)sqlite3DbMallocZero(lVar1,0x68);
    if (local_150 == (undefined8 *)0x0) {
joined_r0x004501c8:
      if ((lVar1 != 0) && (lVar12 = *(long *)(lVar1 + 0x158), lVar12 != 0)) {
        *(int *)(lVar12 + 0x30) = *(int *)(lVar12 + 0x30) + 1;
        *(undefined4 *)(lVar12 + 0x18) = 7;
      }
    }
    else {
      local_90 = (code *)0x0;
      uStack_88 = 0;
      local_80 = 0;
      local_a8._8_8_ = agginfoPersistExprCb;
      local_a8._0_8_ = param_1;
      pcStack_98 = sqlite3SelectWalkNoop;
      sqlite3WalkSelect(local_a8,param_2);
      uVar6 = *(uint *)(param_2 + 4);
      if ((uVar6 & 8) == 0) {
        piVar10 = *(int **)(param_2 + 0x48);
        local_a8._8_8_ = disallowAggregatesInOrderByCb;
        pcStack_98 = (code *)0x0;
        if ((piVar10 != (int *)0x0) && (iVar17 = *piVar10, 0 < iVar17)) {
          plVar15 = (long *)(piVar10 + 2);
          do {
            if ((*plVar15 != 0) && (iVar7 = walkExpr(local_a8), iVar7 != 0)) break;
            plVar15 = plVar15 + 3;
          } while ((long *)(piVar10 + (ulong)(iVar17 - 1) * 6 + 8) != plVar15);
          uVar6 = *(uint *)(param_2 + 4);
        }
      }
      *(undefined1 (*) [16])(param_2 + 0x28) = (undefined1  [16])0x0;
      *(uint *)(param_2 + 4) = uVar6 & 0xfffffff7 | 0x100000;
      *(undefined1 (*) [16])(param_2 + 0x38) = (undefined1  [16])0x0;
      uVar9 = exprListAppendList(param_1,0,*(undefined8 *)(lVar12 + 0x10),1);
      piVar10 = (int *)exprListAppendList(param_1,uVar9,*(undefined8 *)(lVar12 + 0x18),1);
      if ((piVar10 != (int *)0x0) && (piVar5 = *(int **)(param_2 + 0x48), piVar5 != (int *)0x0)) {
        iVar17 = *piVar10;
        if (*piVar5 <= iVar17) {
          *piVar10 = *piVar5;
          iVar7 = sqlite3ExprListCompare(piVar10,piVar5,0xffffffff);
          if (iVar7 == 0) {
            if (*(long *)(param_2 + 0x48) != 0) {
              exprListDeleteNN(lVar1);
            }
            *(undefined8 *)(param_2 + 0x48) = 0;
          }
          *piVar10 = iVar17;
        }
      }
      iVar17 = *(int *)((long)param_1 + 0x34);
      *(int *)(lVar12 + 0x58) = iVar17;
      piVar5 = *(int **)(param_2 + 0x20);
      *(int *)((long)param_1 + 0x34) = iVar17 + 4;
      local_b8 = 0;
      local_c8 = (undefined4 *)0x0;
      local_60 = (undefined1  [16])0x0;
      local_70 = selectWindowRewriteExprCb;
      pcStack_68 = selectWindowRewriteSelectCb;
      puVar11 = (undefined4 *)0x0;
      if (piVar5 != (int *)0x0) {
        iVar17 = *piVar5;
        if (iVar17 < 1) {
          puVar11 = (undefined4 *)0x0;
        }
        else {
          plVar15 = (long *)(piVar5 + 2);
          local_d8 = lVar12;
          uStack_d0 = uVar16;
          local_c0 = local_150;
          local_78 = param_1;
          local_50 = &local_d8;
          do {
            if ((*plVar15 != 0) && (iVar7 = walkExpr(&local_78), iVar7 != 0)) break;
            plVar15 = plVar15 + 3;
          } while (plVar15 != (long *)(piVar5 + (ulong)(iVar17 - 1) * 6 + 8));
          puVar11 = local_c8;
        }
      }
      local_b8 = 0;
      piVar5 = *(int **)(param_2 + 0x48);
      local_60 = (undefined1  [16])0x0;
      local_70 = selectWindowRewriteExprCb;
      pcStack_68 = selectWindowRewriteSelectCb;
      local_d8 = lVar12;
      uStack_d0 = uVar16;
      local_c8 = puVar11;
      local_c0 = local_150;
      local_78 = param_1;
      local_50 = &local_d8;
      if (piVar5 != (int *)0x0) {
        iVar17 = *piVar5;
        if (0 < iVar17) {
          plVar15 = (long *)(piVar5 + 2);
          do {
            if ((*plVar15 != 0) && (iVar7 = walkExpr(&local_78), iVar7 != 0)) break;
            plVar15 = plVar15 + 3;
          } while ((long *)(piVar5 + (ulong)(iVar17 - 1) * 6 + 8) != plVar15);
        }
      }
      uVar8 = 0;
      if (local_c8 != (undefined4 *)0x0) {
        uVar8 = *local_c8;
      }
      *(undefined4 *)(lVar12 + 0x78) = uVar8;
      uVar9 = exprListAppendList(param_1,local_c8,*(undefined8 *)(lVar12 + 0x10),0);
      puVar11 = (undefined4 *)exprListAppendList(param_1,uVar9,*(undefined8 *)(lVar12 + 0x18),0);
      lVar13 = lVar12;
      do {
        piVar5 = *(int **)(*(long *)(lVar13 + 0x70) + 0x20);
        if ((*(byte *)(*(long *)(lVar13 + 0x50) + 6) & 0x10) == 0) {
          uVar8 = 0;
          if (puVar11 != (undefined4 *)0x0) {
            uVar8 = *puVar11;
          }
          *(undefined4 *)(lVar13 + 0x7c) = uVar8;
          puVar11 = (undefined4 *)exprListAppendList(param_1,puVar11,piVar5,0);
        }
        else {
          local_b8 = 0;
          local_60 = (undefined1  [16])0x0;
          local_70 = selectWindowRewriteExprCb;
          pcStack_68 = selectWindowRewriteSelectCb;
          local_d8 = lVar12;
          uStack_d0 = uVar16;
          local_c8 = puVar11;
          local_c0 = local_150;
          local_78 = param_1;
          local_50 = &local_d8;
          if (piVar5 != (int *)0x0) {
            iVar17 = *piVar5;
            if (0 < iVar17) {
              plVar15 = (long *)(piVar5 + 2);
              do {
                if ((*plVar15 != 0) && (iVar7 = walkExpr(&local_78), iVar7 != 0)) break;
                plVar15 = plVar15 + 3;
              } while (plVar15 != (long *)(piVar5 + (ulong)(iVar17 - 1) * 6 + 8));
            }
          }
          uVar8 = 0;
          if (local_c8 != (undefined4 *)0x0) {
            uVar8 = *local_c8;
          }
          *(undefined4 *)(lVar13 + 0x7c) = uVar8;
          *(undefined1 *)(lVar13 + 0x8c) = 1;
          puVar11 = local_c8;
        }
        if (*(long *)(lVar13 + 0x48) != 0) {
          uVar9 = exprDup(lVar1,*(long *)(lVar13 + 0x48),0,0);
          puVar11 = (undefined4 *)sqlite3ExprListAppend(param_1,puVar11,uVar9);
        }
        iVar17 = (int)param_1[7] + 1;
        iVar7 = (int)param_1[7] + 2;
        *(int *)(lVar13 + 0x5c) = iVar17;
        *(int *)(param_1 + 7) = iVar7;
        *(int *)(lVar13 + 0x60) = iVar7;
        sqlite3VdbeAddOp3(local_108,0x49,0,iVar17,0);
        lVar13 = *(long *)(lVar13 + 0x40);
      } while (lVar13 != 0);
      if (puVar11 == (undefined4 *)0x0) {
        local_78 = (long *)0x4b983a;
        local_70 = (code *)CONCAT44(local_70._4_4_,1);
        uVar9 = sqlite3ExprAlloc(lVar1,0x9a,&local_78,0);
        puVar11 = (undefined4 *)sqlite3ExprListAppendNew(*param_1,uVar9);
      }
      lVar12 = sqlite3SelectNew(param_1,puVar11,uVar16,uVar2,uVar3,uVar4,piVar10,0,0);
      lVar13 = sqlite3SrcListAppend(param_1,0,0,0);
      *(long *)(param_2 + 0x28) = lVar13;
      if (lVar13 == 0) {
        if (lVar12 != 0) {
          clearSelect(lVar1,lVar12,1);
        }
        iVar17 = 0;
      }
      else {
        *(long *)(lVar13 + 0x30) = lVar12;
        iVar17 = 7;
        sqlite3SrcListAssignCursors(param_1,lVar13);
        *(uint *)(lVar12 + 4) = *(uint *)(lVar12 + 4) | 0x8000040;
        puVar14 = (undefined8 *)sqlite3ResultSetOfSelect(param_1,lVar12,0x40);
        *(uint *)(lVar12 + 4) = *(uint *)(lVar12 + 4) | local_10c & 8;
        if (puVar14 != (undefined8 *)0x0) {
          uVar16 = puVar14[1];
          iVar17 = 0;
          *local_150 = *puVar14;
          local_150[1] = uVar16;
          uVar16 = puVar14[3];
          local_150[2] = puVar14[2];
          local_150[3] = uVar16;
          uVar16 = puVar14[5];
          local_150[4] = puVar14[4];
          local_150[5] = uVar16;
          uVar16 = puVar14[7];
          local_150[6] = puVar14[6];
          local_150[7] = uVar16;
          uVar16 = puVar14[9];
          local_150[8] = puVar14[8];
          local_150[9] = uVar16;
          uVar16 = puVar14[0xb];
          local_150[10] = puVar14[10];
          local_150[0xb] = uVar16;
          uVar16 = puVar14[0xc];
          *(uint *)(local_150 + 6) = *(uint *)(local_150 + 6) | 0x4000;
          local_150[0xc] = uVar16;
          *(undefined8 **)(*(long *)(param_2 + 0x28) + 0x28) = local_150;
          uStack_88 = 0;
          local_80 = 0;
          local_90 = sqlite3WalkerDepthDecrease;
          local_a8 = ZEXT816(0x40a610) << 0x40;
          pcStack_98 = sqlite3WalkerDepthIncrease;
          sqlite3WalkSelect(local_a8,lVar12);
          local_150 = puVar14;
        }
      }
      if (*(char *)(lVar1 + 99) != '\0') {
        iVar17 = 7;
      }
      if (*param_1 == 0) {
        plVar15 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar15 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
      }
      if (plVar15 == (long *)0x0) {
        sqlite3DbFree(*param_1,local_150);
      }
      else {
        *plVar15 = param_1[0x30];
        param_1[0x30] = (long)plVar15;
        plVar15[1] = (long)local_150;
        plVar15[2] = (long)sqlite3DbFree;
      }
      if (iVar17 == 0) goto LAB_0044f9d5;
      if ((int)param_1[6] == 0) {
        lVar1 = *param_1;
        goto joined_r0x004501c8;
      }
    }
    uVar16 = 7;
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar16;
}

