
void renameTableFunc(long *param_1,undefined8 param_2,long *param_3)

{
  uint *puVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  int *piVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  long lVar9;
  long lVar10;
  undefined8 uVar11;
  long lVar12;
  undefined8 uVar13;
  long *plVar14;
  long lVar15;
  long **pplVar16;
  uint uVar17;
  ulong uVar18;
  long in_FS_OFFSET;
  undefined8 extraout_XMM0_Qa;
  long local_2a0;
  undefined1 local_268 [16];
  undefined1 local_258 [16];
  undefined1 *local_248;
  code *local_240;
  code *pcStack_238;
  undefined8 local_230;
  undefined1 *local_220;
  undefined1 *local_218;
  undefined1 local_210 [16];
  undefined1 local_200 [16];
  undefined1 local_1f0 [16];
  undefined1 local_1d8 [8];
  long local_1d0;
  int local_1c0;
  int local_1a8;
  long *local_a0;
  long *local_98;
  long local_90;
  long *local_50 [2];
  long local_40;
  
  lVar12 = *param_3;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = *(long *)(*param_1 + 0x28);
  uVar8 = 0;
  if (lVar12 != 0) {
    if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
      uVar8 = *(undefined8 *)(lVar12 + 0x10);
    }
    else if ((*(ushort *)(lVar12 + 8) & 1) == 0) {
      uVar8 = valueToText(lVar12,1);
    }
    else {
      uVar8 = 0;
    }
  }
  lVar12 = param_3[3];
  lVar9 = 0;
  if (lVar12 != 0) {
    if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
      lVar9 = *(long *)(lVar12 + 0x10);
    }
    else if ((*(ushort *)(lVar12 + 8) & 1) == 0) {
      lVar9 = valueToText(lVar12,1);
    }
    else {
      lVar9 = 0;
    }
  }
  lVar12 = param_3[4];
  lVar10 = 0;
  if (lVar12 != 0) {
    if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
      lVar10 = *(long *)(lVar12 + 0x10);
    }
    else if ((*(ushort *)(lVar12 + 8) & 1) == 0) {
      lVar10 = valueToText(lVar12,1);
    }
    else {
      lVar10 = 0;
    }
  }
  lVar12 = param_3[5];
  if (lVar12 == 0) {
LAB_004a5430:
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3VdbeIntValue(param_3[6]);
      return;
    }
    goto LAB_004a5922;
  }
  if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
    local_2a0 = *(long *)(lVar12 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar12 + 8) & 1) != 0) goto LAB_004a5430;
    local_2a0 = valueToText(lVar12,1);
  }
  uVar11 = sqlite3VdbeIntValue(param_3[6]);
  if ((lVar9 != 0 && lVar10 != 0) && (local_2a0 != 0)) {
    uVar3 = *(undefined8 *)(lVar2 + 0x1f0);
    *(undefined8 *)(lVar2 + 0x1f0) = 0;
    if (0 < *(int *)(lVar2 + 0x28)) {
      lVar12 = *(long *)(lVar2 + 0x20);
      lVar15 = (long)*(int *)(lVar2 + 0x28) * 0x20 + lVar12;
      do {
        puVar4 = *(undefined8 **)(lVar12 + 8);
        if (puVar4 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar4[1] + 8) = *puVar4;
        }
        lVar12 = lVar12 + 0x20;
      } while (lVar12 != lVar15);
    }
    local_268 = (undefined1  [16])0x0;
    local_258 = (undefined1  [16])0x0;
    uVar13 = sqlite3FindTable(lVar2,lVar10,uVar8);
    local_258._0_8_ = uVar13;
    local_240 = renameTableExprCb;
    pcStack_238 = renameTableSelectCb;
    local_248 = local_1d8;
    local_230 = extraout_XMM0_Qa;
    local_220 = local_268;
    iVar6 = renameParseSql(local_1d8,uVar8,lVar2,lVar9,uVar11);
    if (iVar6 == 0) {
      uVar18 = *(ulong *)(lVar2 + 0x30);
      uVar17 = (uint)uVar18;
      if (local_a0 == (long *)0x0) {
        if (local_98 == (long *)0x0) {
          lVar12 = *(long *)(local_90 + 8);
          iVar6 = sqlite3_stricmp(lVar12,lVar10);
          if ((((iVar6 == 0) && (*(long *)(local_258._0_8_ + 0x60) == *(long *)(local_90 + 0x30)))
              && (lVar12 != 0)) && (local_50[0] != (long *)0x0)) {
            pplVar16 = local_50;
            plVar14 = local_50[0];
            do {
              if (lVar12 == *plVar14) {
                *pplVar16 = (long *)plVar14[3];
                local_268._8_4_ = local_268._8_4_ + 1;
                plVar14[3] = local_268._0_8_;
                local_268._0_8_ = plVar14;
                break;
              }
              pplVar16 = (long **)(plVar14 + 3);
              plVar14 = (long *)plVar14[3];
            } while (plVar14 != (long *)0x0);
          }
          if ((uVar17 & 0x4000000) == 0) {
            iVar6 = renameResolveTrigger(local_1d8);
            if (iVar6 != 0) goto LAB_004a5397;
            renameWalkTrigger(&local_248,local_90);
            for (lVar12 = *(long *)(local_90 + 0x38); lVar12 != 0; lVar12 = *(long *)(lVar12 + 0x50)
                ) {
              lVar15 = *(long *)(lVar12 + 0x18);
              if (((lVar15 != 0) && (iVar6 = sqlite3_stricmp(lVar15,lVar10), iVar6 == 0)) &&
                 (local_50[0] != (long *)0x0)) {
                pplVar16 = local_50;
                plVar14 = local_50[0];
                do {
                  if (lVar15 == *plVar14) {
                    *pplVar16 = (long *)plVar14[3];
                    local_268._8_4_ = local_268._8_4_ + 1;
                    plVar14[3] = local_268._0_8_;
                    local_268._0_8_ = plVar14;
                    break;
                  }
                  pplVar16 = (long **)(plVar14 + 3);
                  plVar14 = (long *)plVar14[3];
                } while (plVar14 != (long *)0x0);
              }
            }
          }
        }
        else {
          if ((*local_98 != 0) && (local_50[0] != (long *)0x0)) {
            pplVar16 = local_50;
            plVar14 = local_50[0];
            do {
              if (*local_98 == *plVar14) {
                *pplVar16 = (long *)plVar14[3];
                local_268._8_4_ = local_268._8_4_ + 1;
                plVar14[3] = local_268._0_8_;
                local_268._0_8_ = plVar14;
                break;
              }
              pplVar16 = (long **)(plVar14 + 3);
              plVar14 = (long *)plVar14[3];
            } while (plVar14 != (long *)0x0);
          }
          if (((uVar18 & 0x4000000) == 0) && (local_98[9] != 0)) {
            walkExpr(&local_248);
          }
        }
      }
      else if (*(char *)((long)local_a0 + 0x3f) == '\x02') {
        if ((uVar18 & 0x4000000) == 0) {
          lVar12 = local_a0[8];
          local_210 = (undefined1  [16])0x0;
          local_200 = (undefined1  [16])0x0;
          local_1f0 = (undefined1  [16])0x0;
          puVar1 = (uint *)(lVar12 + 4);
          *puVar1 = *puVar1 & 0xffdfffff;
          local_218 = local_1d8;
          sqlite3SelectPrep(local_1d8,lVar12,&local_218);
          if (local_1a8 == 0) {
            sqlite3WalkSelect(&local_248,local_a0[8]);
          }
          else {
            iVar6 = local_1c0;
            if (local_1c0 != 0) goto LAB_004a5397;
          }
        }
      }
      else {
        if (((uVar17 & 0x4004000) != 0x4000000) && (*(char *)((long)local_a0 + 0x3f) != '\x01')) {
          for (lVar12 = local_a0[9]; lVar12 != 0; lVar12 = *(long *)(lVar12 + 8)) {
            lVar15 = *(long *)(lVar12 + 0x10);
            iVar6 = sqlite3_stricmp(lVar15,lVar10);
            uVar17 = (uint)uVar18;
            if (((iVar6 == 0) && (lVar15 != 0)) && (local_50[0] != (long *)0x0)) {
              pplVar16 = local_50;
              plVar14 = local_50[0];
              do {
                if (lVar15 == *plVar14) {
                  *pplVar16 = (long *)plVar14[3];
                  local_268._8_4_ = local_268._8_4_ + 1;
                  plVar14[3] = local_268._0_8_;
                  local_268._0_8_ = plVar14;
                  break;
                }
                pplVar16 = (long **)(plVar14 + 3);
                plVar14 = (long *)plVar14[3];
              } while (plVar14 != (long *)0x0);
            }
          }
        }
        lVar12 = *local_a0;
        iVar6 = sqlite3_stricmp(lVar10,lVar12);
        if (iVar6 == 0) {
          local_258._0_8_ = local_a0;
          if ((((uVar17 & 0x4000000) == 0) && (piVar5 = (int *)local_a0[4], piVar5 != (int *)0x0))
             && (iVar6 = *piVar5, 0 < iVar6)) {
            plVar14 = (long *)(piVar5 + 2);
            do {
              if ((*plVar14 != 0) && (iVar7 = walkExpr(&local_248), iVar7 != 0)) break;
              plVar14 = plVar14 + 3;
            } while ((long *)(piVar5 + (ulong)(iVar6 - 1) * 6 + 8) != plVar14);
            lVar12 = *local_a0;
          }
          if ((lVar12 != 0) && (local_50[0] != (long *)0x0)) {
            pplVar16 = local_50;
            plVar14 = local_50[0];
            do {
              if (lVar12 == *plVar14) {
                *pplVar16 = (long *)plVar14[3];
                local_268._8_4_ = local_268._8_4_ + 1;
                plVar14[3] = local_268._0_8_;
                local_268._0_8_ = plVar14;
                break;
              }
              pplVar16 = (long **)(plVar14 + 3);
              plVar14 = (long *)plVar14[3];
            } while (plVar14 != (long *)0x0);
          }
        }
      }
      iVar6 = renameEditSql(param_1,local_268,lVar9,local_2a0,1);
      if (iVar6 != 0) {
        iVar6 = 7;
        goto LAB_004a5397;
      }
    }
    else {
LAB_004a5397:
      if (local_1d0 == 0) {
        sqlite3_result_error_code(param_1,iVar6);
      }
      else {
        renameColumnParseError(param_1,"",param_3[1],param_3[2],local_1d8);
      }
    }
    renameParseCleanup(local_1d8);
    lVar12 = local_268._0_8_;
    while (lVar12 != 0) {
      lVar9 = *(long *)(lVar12 + 0x18);
      sqlite3DbFreeNN(lVar2,lVar12);
      lVar12 = lVar9;
    }
    *(undefined8 *)(lVar2 + 0x1f0) = uVar3;
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004a5922:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

