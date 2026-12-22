
long * getRowTrigger(long *param_1,long *param_2,long param_3,uint param_4)

{
  char cVar1;
  undefined1 uVar2;
  long lVar3;
  uint uVar4;
  int iVar5;
  long *plVar6;
  undefined8 *puVar7;
  long *plVar8;
  undefined8 uVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  undefined8 uVar13;
  long lVar14;
  undefined8 uVar15;
  long lVar16;
  uint uVar17;
  long *plVar18;
  char *pcVar19;
  long in_FS_OFFSET;
  undefined1 local_a8 [4];
  undefined1 local_a4 [16];
  undefined8 local_90;
  long *local_78;
  undefined1 local_70 [16];
  undefined1 local_60 [16];
  undefined1 local_50 [16];
  long local_40;
  
  plVar18 = (long *)param_1[0x14];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (plVar18 == (long *)0x0) {
    plVar6 = (long *)param_1[0x2e];
    if (plVar6 != (long *)0x0) goto LAB_0049879d;
    plVar18 = param_1;
  }
  else {
    plVar6 = (long *)plVar18[0x2e];
    if (plVar6 != (long *)0x0) {
LAB_0049879d:
      do {
        if (((long *)*plVar6 == param_2) && (*(uint *)(plVar6 + 3) == param_4)) goto LAB_004987a8;
        plVar6 = (long *)plVar6[1];
      } while (plVar6 != (long *)0x0);
      if (plVar18 == (long *)0x0) {
        plVar18 = param_1;
      }
    }
  }
  lVar3 = *param_1;
  plVar6 = (long *)sqlite3DbMallocZero(lVar3,0x28);
  if (plVar6 != (long *)0x0) {
    plVar6[1] = plVar18[0x2e];
    plVar18[0x2e] = (long)plVar6;
    puVar7 = (undefined8 *)sqlite3DbMallocZero(lVar3,0x30);
    plVar6[2] = (long)puVar7;
    if (puVar7 != (undefined8 *)0x0) {
      lVar10 = plVar18[2];
      puVar7[5] = *(undefined8 *)(lVar10 + 0x120);
      *(undefined8 **)(lVar10 + 0x120) = puVar7;
      *plVar6 = (long)param_2;
      *(uint *)(plVar6 + 3) = param_4;
      *(undefined8 *)((long)plVar6 + 0x1c) = 0xffffffffffffffff;
      plVar8 = (long *)sqlite3DbMallocZero(lVar3,400);
      if (plVar8 != (long *)0x0) {
        lVar10 = *param_2;
        plVar8[0x15] = param_3;
        local_70 = (undefined1  [16])0x0;
        plVar8[0x14] = (long)plVar18;
        plVar8[0x2a] = lVar10;
        local_60 = (undefined1  [16])0x0;
        local_50 = (undefined1  [16])0x0;
        lVar16 = plVar8[2];
        *plVar8 = lVar3;
        *(char *)((long)plVar8 + 0xc4) = (char)param_2[2];
        *(int *)(plVar8 + 0x17) = (int)param_1[0x17];
        *(undefined1 *)((long)plVar8 + 0x25) = *(undefined1 *)((long)param_1 + 0x25);
        local_78 = plVar8;
        if (lVar16 == 0) {
          lVar16 = sqlite3VdbeCreate(plVar8);
          if (lVar16 != 0) {
            lVar10 = *param_2;
            goto LAB_00498924;
          }
        }
        else {
LAB_00498924:
          if (lVar10 != 0) {
            uVar9 = sqlite3MPrintf(lVar3,"-- TRIGGER %s");
            sqlite3VdbeChangeP4(lVar16,0xffffffff,uVar9,0xfffffff9);
          }
          if (param_2[3] == 0) {
LAB_00498a03:
            pcVar19 = (char *)param_2[7];
            if (pcVar19 != (char *)0x0) {
              lVar10 = plVar8[2];
              lVar11 = *plVar8;
              uVar17 = 0;
LAB_00498a9d:
              do {
                uVar4 = param_4;
                if (param_4 == 0xb) {
                  uVar4 = (uint)(byte)pcVar19[1];
                }
                *(char *)((long)plVar8 + 0xc6) = (char)uVar4;
                if (*(long *)(pcVar19 + 0x48) != 0) {
                  uVar9 = sqlite3MPrintf(lVar11,"-- %s");
                  iVar5 = *(int *)(lVar10 + 0x98);
                  if (iVar5 < *(int *)(lVar10 + 0x9c)) {
                    *(int *)(lVar10 + 0x98) = iVar5 + 1;
                    lVar12 = (long)iVar5;
                    lVar14 = *(long *)(lVar10 + 0x90);
                    *(undefined8 *)(lVar14 + lVar12 * 0x18) = 0x7fffffff000000b0;
                    *(undefined8 *)(lVar14 + 8 + lVar12 * 0x18) = 1;
                    *(undefined8 *)(lVar14 + 0x10 + lVar12 * 0x18) = 0;
                  }
                  else {
                    iVar5 = growOp3(lVar10,0xb0,0x7fffffff,1,0);
                  }
                  sqlite3VdbeChangeP4(lVar10,iVar5,uVar9,0xfffffff9);
                }
                cVar1 = *pcVar19;
                if (cVar1 == '\x7f') {
                  uVar9 = 0;
                  if (*(long *)(pcVar19 + 0x28) != 0) {
                    uVar9 = exprDup(lVar11,*(long *)(pcVar19 + 0x28),0,0);
                  }
                  uVar13 = sqlite3TriggerStepSrc(plVar8,pcVar19);
                  sqlite3DeleteFrom_constprop_0(plVar8,uVar13,uVar9);
                  lVar14 = (long)*(int *)(lVar10 + 0x98);
                  if (*(int *)(lVar10 + 0x98) < *(int *)(lVar10 + 0x9c)) goto LAB_00498bc0;
LAB_00498c3c:
                  growOp3(lVar10,0x81,0,0,0);
                }
                else {
                  if (cVar1 == -0x80) {
                    uVar2 = *(undefined1 *)((long)plVar8 + 0xc6);
                    uVar9 = 0;
                    if (*(long *)(pcVar19 + 0x28) != 0) {
                      uVar9 = exprDup(lVar11,*(long *)(pcVar19 + 0x28),0,0);
                    }
                    uVar13 = sqlite3ExprListDup(lVar11,*(undefined8 *)(pcVar19 + 0x30),0);
                    uVar15 = sqlite3TriggerStepSrc(plVar8,pcVar19);
                    sqlite3Update_constprop_0(plVar8,uVar15,uVar13,uVar9,uVar2,0);
                    lVar14 = (long)*(int *)(lVar10 + 0x98);
                    if (*(int *)(lVar10 + 0x9c) <= *(int *)(lVar10 + 0x98)) goto LAB_00498c3c;
                  }
                  else {
                    if (cVar1 != '~') {
                      lVar14 = sqlite3SelectDup(lVar11,*(undefined8 *)(pcVar19 + 0x10),0);
                      local_a8[0] = 4;
                      local_90 = 0;
                      local_a4 = (undefined1  [16])0x0;
                      sqlite3Select(plVar8,lVar14,local_a8);
                      if (lVar14 != 0) {
                        clearSelect(lVar11,lVar14,1);
                      }
                      goto LAB_00498a90;
                    }
                    sqlite3UpsertDup(lVar11,*(undefined8 *)(pcVar19 + 0x40));
                    sqlite3IdListDup(lVar11,*(undefined8 *)(pcVar19 + 0x38));
                    uVar9 = sqlite3SelectDup(lVar11,*(undefined8 *)(pcVar19 + 0x10),0);
                    uVar13 = sqlite3TriggerStepSrc(plVar8,pcVar19);
                    sqlite3Insert(plVar8,uVar13,uVar9);
                    lVar14 = (long)*(int *)(lVar10 + 0x98);
                    if (*(int *)(lVar10 + 0x9c) <= *(int *)(lVar10 + 0x98)) goto LAB_00498c3c;
                  }
LAB_00498bc0:
                  *(int *)(lVar10 + 0x98) = (int)lVar14 + 1;
                  lVar12 = *(long *)(lVar10 + 0x90);
                  *(undefined8 *)(lVar12 + lVar14 * 0x18) = 0x81;
                  *(undefined8 *)(lVar12 + 8 + lVar14 * 0x18) = 0;
                  *(undefined8 *)(lVar12 + 0x10 + lVar14 * 0x18) = 0;
                }
LAB_00498a90:
                pcVar19 = *(char **)(pcVar19 + 0x50);
              } while (pcVar19 != (char *)0x0);
LAB_00498d01:
              if (uVar17 != 0) {
                lVar10 = *(long *)(lVar16 + 0x18);
                if (*(int *)(lVar10 + 0x44) + *(int *)(lVar10 + 0x48) < 0) {
                  resizeResolveLabel(lVar10,lVar16);
                }
                else {
                  *(undefined4 *)(*(long *)(lVar10 + 0x50) + (long)(int)~uVar17 * 4) =
                       *(undefined4 *)(lVar16 + 0x98);
                }
              }
            }
          }
          else {
            lVar10 = exprDup(lVar3,param_2[3],0,0);
            if ((*(char *)(lVar3 + 99) == '\0') &&
               (iVar5 = sqlite3ResolveExprNames(&local_78,lVar10), iVar5 == 0)) {
              uVar17 = *(int *)((long)plVar8 + 0x44) - 1;
              *(uint *)((long)plVar8 + 0x44) = uVar17;
              sqlite3ExprIfFalse(plVar8,lVar10,uVar17,0x10);
              if (lVar10 != 0) {
                sqlite3ExprDeleteNN(lVar3,lVar10);
              }
              pcVar19 = (char *)param_2[7];
              if (pcVar19 != (char *)0x0) {
LAB_004989fa:
                lVar10 = plVar8[2];
                lVar11 = *plVar8;
                goto LAB_00498a9d;
              }
              goto LAB_00498d01;
            }
            if (lVar10 == 0) goto LAB_00498a03;
            sqlite3ExprDeleteNN(lVar3,lVar10);
            pcVar19 = (char *)param_2[7];
            uVar17 = 0;
            if (pcVar19 != (char *)0x0) goto LAB_004989fa;
          }
          iVar5 = *(int *)(lVar16 + 0x98);
          lVar10 = (long)iVar5;
          if (iVar5 < *(int *)(lVar16 + 0x9c)) {
            *(int *)(lVar16 + 0x98) = iVar5 + 1;
            lVar11 = *(long *)(lVar16 + 0x90);
            *(undefined8 *)(lVar11 + lVar10 * 0x18) = 0x45;
            *(undefined8 *)(lVar11 + 8 + lVar10 * 0x18) = 0;
            *(undefined8 *)(lVar11 + 0x10 + lVar10 * 0x18) = 0;
          }
          else {
            growOp3(lVar16,0x45,0,0,0);
          }
          if ((int)param_1[6] == 0) {
            lVar10 = plVar8[6];
            param_1[1] = plVar8[1];
            *(int *)(param_1 + 6) = (int)lVar10;
            *(int *)(param_1 + 3) = (int)plVar8[3];
LAB_00498d87:
            if ((*(char *)(lVar3 + 99) == '\0') && ((int)param_1[6] == 0)) {
              uVar9 = *(undefined8 *)(lVar16 + 0x90);
              resolveP2Values(lVar16,plVar18 + 0x10);
              *(undefined4 *)(puVar7 + 1) = *(undefined4 *)(lVar16 + 0x98);
              *(undefined8 *)(lVar16 + 0x90) = 0;
              *puVar7 = uVar9;
            }
          }
          else if (plVar8[1] != 0) {
            sqlite3DbFreeNN(*plVar8);
            goto LAB_00498d87;
          }
          uVar9 = *(undefined8 *)((long)plVar8 + 0x34);
          puVar7[4] = param_2;
          *(ulong *)((long)puVar7 + 0xc) = CONCAT44((int)uVar9,(int)((ulong)uVar9 >> 0x20));
          *(undefined8 *)((long)plVar6 + 0x1c) = *(undefined8 *)((long)plVar8 + 0xbc);
          sqlite3VdbeDelete(lVar16);
        }
        sqlite3ParserReset(plVar8);
        sqlite3DbFreeNN(lVar3,plVar8);
        goto LAB_004987a8;
      }
    }
  }
  plVar6 = (long *)0x0;
LAB_004987a8:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return plVar6;
}

