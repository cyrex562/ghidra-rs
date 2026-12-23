
void fkScanChildren(long *param_1,long param_2,long param_3,long param_4,long *param_5,uint *param_6
                   ,undefined4 param_7,int param_8)

{
  uint *puVar1;
  undefined4 uVar2;
  uint uVar3;
  byte bVar4;
  int iVar5;
  int iVar6;
  long *plVar7;
  undefined8 uVar8;
  usize uVar9;
  undefined8 *puVar10;
  undefined8 *puVar11;
  undefined2 uVar12;
  long lVar13;
  undefined4 *puVar14;
  undefined1 *puVar15;
  c_char *pcVar16;
  ulong uVar17;
  uint *puVar18;
  ulong uVar19;
  long lVar20;
  long lVar21;
  long *local_98;
  long lStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  
  plVar7 = (long *)param_1[2];
  lVar13 = *param_1;
  if (plVar7 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar13 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar7 = (long *)sqlite3VdbeCreate(param_1);
  }
  if (param_8 < 0) {
    iVar6 = (int)plVar7[0x13];
    bVar4 = *(byte *)((long)param_5 + 0x2c);
    if (iVar6 < *(int *)((long)plVar7 + 0x9c)) {
      puVar14 = (undefined4 *)(plVar7[0x12] + (long)iVar6 * 0x18);
      *(int *)(plVar7 + 0x13) = iVar6 + 1;
      *puVar14 = 0x30;
      puVar14[1] = (uint)bVar4;
      *(undefined8 *)(puVar14 + 2) = 0;
      *(undefined8 *)(puVar14 + 4) = 0;
    }
    else {
      iVar6 = growOp3(plVar7,0x30,bVar4,0,0);
    }
  }
  else {
    iVar6 = 0;
  }
  if ((int)param_5[5] < 1) {
    lVar20 = 0;
  }
  else {
    lVar21 = 0;
    lVar20 = 0;
    puVar18 = param_6;
    do {
      if (param_4 == 0) {
        uVar12 = 0xffff;
      }
      else {
        uVar12 = *(undefined2 *)(*(long *)(param_4 + 8) + lVar21 * 2);
      }
      uVar8 = exprTableRegister(param_1,param_3,param_7,uVar12);
      puVar1 = (uint *)(param_5 + 8);
      if (param_6 != (uint *)0x0) {
        puVar1 = puVar18;
      }
      pcVar16 = *(c_char **)
                 (*(long *)(*param_5 + 8) +
                 (-((ulong)(*puVar1 >> 0xf) & 1) & 0xfffffffffff00000 |
                 ((ulong)*puVar1 & 0xffff) << 4));
      if (pcVar16 == (c_char *)0x0) {
        uVar9 = 0;
      }
      else {
        uVar9 = strlen(pcVar16);
        uVar9 = uVar9 & 0x3fffffff;
      }
      puVar10 = (undefined8 *)sqlite3DbMallocRawNN(lVar13,uVar9 + 0x49);
      if (puVar10 != (undefined8 *)0x0) {
        puVar10[8] = 0;
        puVar10[1] = 0;
        *puVar10 = 0;
        puVar10[3] = 0;
        puVar10[2] = 0;
        *(undefined1 *)puVar10 = 0x3b;
        puVar10[5] = 0;
        puVar10[4] = 0;
        puVar10[7] = 0;
        puVar10[6] = 0;
        *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
        puVar10[1] = puVar10 + 9;
        if (uVar9 != 0) {
          memcpyFast((____u8)(puVar10 + 9),pcVar16,uVar9);
        }
        *(undefined1 *)((long)puVar10 + uVar9 + 0x48) = 0;
        *(undefined4 *)(puVar10 + 5) = 1;
      }
      uVar8 = sqlite3PExpr(param_1,0x35,uVar8,puVar10);
      lVar20 = sqlite3ExprAnd(param_1,lVar20,uVar8);
      lVar21 = lVar21 + 1;
      puVar18 = puVar18 + 1;
    } while (lVar21 < (int)param_5[5]);
  }
  if ((0 < param_8) && (param_3 == *param_5)) {
    if (*(char *)(param_3 + 0x30) < '\0') {
      if (*(short *)(param_4 + 0x5e) == 0) {
        lVar21 = 0;
      }
      else {
        uVar19 = 0;
        lVar21 = 0;
        do {
          uVar17 = (ulong)*(short *)(*(long *)(param_4 + 8) + uVar19 * 2);
          uVar8 = exprTableRegister(param_1,param_3,param_7,uVar17 & 0xffffffff);
          pcVar16 = *(c_char **)(*(long *)(param_3 + 8) + uVar17 * 0x10);
          if (pcVar16 == (c_char *)0x0) {
            uVar9 = 0;
          }
          else {
            uVar9 = strlen(pcVar16);
            uVar9 = uVar9 & 0x3fffffff;
          }
          puVar10 = (undefined8 *)sqlite3DbMallocRawNN(lVar13,uVar9 + 0x49);
          if (puVar10 != (undefined8 *)0x0) {
            puVar10[8] = 0;
            puVar10[1] = 0;
            *puVar10 = 0;
            puVar10[3] = 0;
            puVar10[2] = 0;
            *(undefined1 *)puVar10 = 0x3b;
            puVar10[5] = 0;
            puVar10[4] = 0;
            puVar10[7] = 0;
            puVar10[6] = 0;
            *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
            puVar10[1] = puVar10 + 9;
            if (uVar9 != 0) {
              memcpyFast((____u8)(puVar10 + 9),pcVar16,uVar9);
            }
            *(undefined1 *)((long)(puVar10 + 9) + uVar9) = 0;
            *(undefined4 *)(puVar10 + 5) = 1;
          }
          uVar8 = sqlite3PExpr(param_1,0x2d,uVar8,puVar10);
          lVar21 = sqlite3ExprAnd(param_1,lVar21,uVar8);
          uVar19 = uVar19 + 1;
        } while (uVar19 < *(ushort *)(param_4 + 0x5e));
      }
      puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
      if (puVar10 == (undefined8 *)0x0) {
        if (lVar21 != 0) {
          sqlite3ExprDeleteNN(*param_1,lVar21);
        }
        puVar10 = (undefined8 *)0x0;
      }
      else {
        puVar10[8] = 0;
        puVar10[1] = 0;
        *puVar10 = 0;
        puVar10[3] = 0;
        puVar10[2] = 0;
        *(undefined1 *)puVar10 = 0x13;
        puVar10[5] = 0;
        puVar10[4] = 0;
        puVar10[7] = 0;
        puVar10[6] = 0;
        *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
        if (lVar21 != 0) {
          uVar3 = *(uint *)(lVar21 + 4);
          puVar10[2] = lVar21;
          *(uint *)((long)puVar10 + 4) = uVar3 & 0x200104;
        }
        exprSetHeight(puVar10);
        if (*(int *)(*param_1 + 0x94) < *(int *)(puVar10 + 5)) {
          sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
        }
      }
    }
    else {
      puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x49);
      if (puVar10 != (undefined8 *)0x0) {
        puVar10[8] = 0;
        puVar10[1] = 0;
        *puVar10 = 0;
        puVar10[3] = 0;
        puVar10[2] = 0;
        *(undefined2 *)puVar10 = 0x44af;
        puVar10[5] = 0;
        puVar10[4] = 0;
        puVar10[7] = 0;
        puVar10[6] = 0;
        *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
        *(undefined1 *)(puVar10 + 9) = 0;
        puVar10[1] = puVar10 + 9;
        *(undefined4 *)(puVar10 + 5) = 1;
        *(undefined4 *)((long)puVar10 + 0x2c) = param_7;
      }
      uVar2 = *(undefined4 *)(param_2 + 0x48);
      puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar13,0x49);
      if (puVar11 != (undefined8 *)0x0) {
        puVar11[8] = param_3;
        puVar11[1] = 0;
        *puVar11 = 0;
        puVar11[3] = 0;
        puVar11[2] = 0;
        *(undefined1 *)puVar11 = 0xa6;
        *(undefined1 *)(puVar11 + 9) = 0;
        puVar11[1] = puVar11 + 9;
        puVar11[5] = 0;
        puVar11[4] = 0;
        puVar11[7] = 0;
        puVar11[6] = 0;
        *(undefined4 *)(puVar11 + 5) = 1;
        *(undefined4 *)((long)puVar11 + 0x2c) = uVar2;
        *(undefined4 *)(puVar11 + 6) = 0xffffffff;
      }
      puVar10 = (undefined8 *)sqlite3PExpr(param_1,0x34,puVar10);
    }
    lVar20 = sqlite3ExprAnd(param_1,lVar20,puVar10);
  }
  local_68 = 0;
  uStack_70 = 0;
  local_78 = 0;
  uStack_80 = 0;
  local_88 = 0;
  local_98 = param_1;
  lStack_90 = param_2;
  sqlite3ResolveExprNames(&local_98,lVar20);
  if ((int)param_1[6] == 0) {
    lVar21 = sqlite3WhereBegin(param_1,param_2,lVar20,0,0,0,0);
    bVar4 = *(byte *)((long)param_5 + 0x2c);
    iVar5 = (int)plVar7[0x13];
    if (iVar5 < *(int *)((long)plVar7 + 0x9c)) {
      puVar14 = (undefined4 *)(plVar7[0x12] + (long)iVar5 * 0x18);
      *(int *)(plVar7 + 0x13) = iVar5 + 1;
      *puVar14 = 0x9c;
      puVar14[1] = (uint)bVar4;
      puVar14[2] = param_8;
      puVar14[3] = 0;
      *(undefined8 *)(puVar14 + 4) = 0;
    }
    else {
      growOp3(plVar7,0x9c,bVar4,param_8,0);
    }
    if (lVar21 != 0) {
      sqlite3WhereEnd();
    }
  }
  if (lVar20 != 0) {
    sqlite3ExprDeleteNN(lVar13,lVar20);
  }
  if (iVar6 != 0) {
    iVar5 = (int)plVar7[0x13] + -1;
    if (iVar6 == iVar5) {
      *(int *)(plVar7 + 0x13) = iVar6;
    }
    else {
      if (*(char *)(*plVar7 + 99) == '\0') {
        if (-1 < iVar6) {
          iVar5 = iVar6;
        }
        puVar15 = (undefined1 *)(plVar7[0x12] + (long)iVar5 * 0x18);
      }
      else {
        puVar15 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar15 + 8) = (int)plVar7[0x13];
    }
  }
  return;
}

