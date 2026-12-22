
void codeReturningTrigger(long *param_1,long param_2,long param_3,undefined4 param_4)

{
  byte *pbVar1;
  undefined1 uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  char *pcVar6;
  uint uVar7;
  undefined8 *puVar8;
  size_t sVar9;
  undefined8 uVar10;
  int *piVar11;
  long lVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  long lVar16;
  int *piVar17;
  int *piVar18;
  int iVar19;
  long lVar20;
  long in_FS_OFFSET;
  undefined1 local_188 [16];
  undefined4 local_178;
  undefined1 auStack_174 [12];
  undefined1 local_168 [16];
  undefined8 local_158;
  undefined8 local_148 [5];
  long local_120;
  undefined4 local_100;
  undefined8 local_c8 [4];
  long local_a8;
  undefined8 *local_a0;
  long local_40;
  
  lVar3 = *param_1;
  lVar4 = param_1[0x16];
  lVar5 = param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puVar8 = local_c8;
  for (lVar12 = 0x10; lVar12 != 0; lVar12 = lVar12 + -1) {
    *puVar8 = 0;
    puVar8 = puVar8 + 1;
  }
  puVar8 = local_148;
  for (lVar12 = 0xf; lVar12 != 0; lVar12 = lVar12 + -1) {
    *puVar8 = 0;
    puVar8 = puVar8 + 1;
  }
  local_a8 = sqlite3ExprListDup(lVar3,*(undefined8 *)(lVar4 + 8),0);
  local_148[0]._0_4_ = 1;
  local_100 = 0xffffffff;
  local_120 = param_3;
  local_a0 = local_148;
  sqlite3SelectPrep(param_1,local_c8,0);
  if ((*(char *)(lVar3 + 99) == '\0') && ((int)param_1[6] == 0)) {
    sqlite3GenerateColumnNames(param_1,local_c8);
  }
  if (local_a8 != 0) {
    exprListDeleteNN(lVar3);
  }
  piVar18 = *(int **)(lVar4 + 8);
  if (0 < *piVar18) {
    lVar12 = *param_1;
    piVar11 = (int *)0x0;
    piVar17 = piVar18 + 2;
    iVar19 = 0;
LAB_00478231:
    do {
      pcVar6 = *(char **)piVar17;
      if (pcVar6 != (char *)0x0) {
        if (*pcVar6 != -0x4d) {
          if ((*pcVar6 != -0x74) || (**(char **)(pcVar6 + 0x18) != -0x4d)) {
            uVar10 = exprDup(lVar12,pcVar6,0,0);
            piVar11 = (int *)sqlite3ExprListAppend(param_1,piVar11,uVar10);
            if ((*(char *)(lVar12 + 99) == '\0') && (*(long *)(piVar17 + 2) != 0)) {
              iVar13 = *piVar11;
              uVar10 = sqlite3DbStrDup(lVar12);
              lVar16 = (long)(iVar13 + -1);
              *(undefined8 *)(piVar11 + lVar16 * 6 + 4) = uVar10;
              *(byte *)((long)piVar11 + lVar16 * 0x18 + 0x19) =
                   *(byte *)((long)piVar11 + lVar16 * 0x18 + 0x19) & 0xfc |
                   *(byte *)((long)piVar18 + (long)iVar19 * 0x18 + 0x19) & 3;
            }
            goto LAB_00478220;
          }
          sqlite3ErrorMsg(param_1,"RETURNING may not use \"TABLE.*\" wildcards");
        }
        if (0 < *(short *)(param_3 + 0x36)) {
          lVar16 = 0;
LAB_00478291:
          do {
            lVar20 = lVar16 * 0x10;
            puVar8 = (undefined8 *)(*(long *)(param_3 + 8) + lVar20);
            if ((*(byte *)((long)puVar8 + 0xe) & 2) == 0) {
              pcVar6 = (char *)*puVar8;
              local_188._0_8_ = pcVar6;
              if (pcVar6 == (char *)0x0) {
                uVar7 = 0;
              }
              else {
                sVar9 = strlen(pcVar6);
                uVar7 = (uint)sVar9 & 0x3fffffff;
              }
              local_188._8_4_ = uVar7;
              uVar10 = sqlite3ExprAlloc(lVar12,0x3b,local_188);
              piVar11 = (int *)sqlite3ExprListAppend(param_1,piVar11,uVar10);
              if (*(char *)(lVar12 + 99) == '\0') {
                iVar13 = *piVar11;
                lVar16 = lVar16 + 1;
                uVar10 = sqlite3DbStrDup(lVar12,*(undefined8 *)(*(long *)(param_3 + 8) + lVar20));
                pbVar1 = (byte *)((long)piVar11 + (long)(iVar13 + -1) * 0x18 + 0x19);
                *pbVar1 = *pbVar1 & 0xfc;
                *(undefined8 *)(piVar11 + (long)(iVar13 + -1) * 6 + 4) = uVar10;
                if ((int)*(short *)(param_3 + 0x36) <= (int)lVar16) break;
                goto LAB_00478291;
              }
            }
            lVar16 = lVar16 + 1;
          } while ((int)lVar16 < (int)*(short *)(param_3 + 0x36));
          piVar17 = piVar17 + 6;
          iVar19 = iVar19 + 1;
          if (*piVar18 <= iVar19) break;
          goto LAB_00478231;
        }
      }
LAB_00478220:
      iVar19 = iVar19 + 1;
      piVar17 = piVar17 + 6;
    } while (iVar19 < *piVar18);
    if (piVar11 != (int *)0x0) {
      local_158 = 0;
      if (*(int *)(lVar4 + 0xbc) == 0) {
        *(int *)(lVar4 + 0xbc) = *piVar11;
        iVar19 = *(int *)((long)param_1 + 0x34);
        *(int *)((long)param_1 + 0x34) = iVar19 + 1;
        *(int *)(lVar4 + 0xb8) = iVar19;
      }
      local_188._8_8_ = 0;
      local_188._0_8_ = param_1;
      local_168._0_12_ = ZEXT412(0x400) << 0x40;
      local_168._12_4_ = 0;
      auStack_174 = SUB1612((undefined1  [16])0x0,4);
      local_178 = param_4;
      uVar2 = *(undefined1 *)(param_2 + 0x10);
      param_1[0x15] = param_3;
      *(undefined1 *)((long)param_1 + 0xc4) = uVar2;
      iVar19 = sqlite3ResolveExprListNames(local_188,piVar11);
      if (iVar19 == 0) {
        iVar19 = *piVar11;
        iVar13 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = (int)param_1[7] + 2 + iVar19;
        *(int *)(lVar4 + 0xc0) = iVar13;
        if (iVar19 < 1) {
          iVar19 = 0;
          iVar15 = iVar13;
        }
        else {
          piVar18 = piVar11 + 2;
          iVar14 = iVar13;
          do {
            uVar10 = *(undefined8 *)piVar18;
            iVar15 = iVar14 + 1;
            piVar18 = piVar18 + 6;
            sqlite3ExprCodeFactorable(param_1,uVar10,iVar14);
            iVar14 = iVar15;
          } while (iVar15 != iVar19 + iVar13);
        }
        sqlite3VdbeAddOp3(lVar5,0x5f,iVar13,iVar19,iVar15);
        sqlite3VdbeAddOp3(lVar5,0x7d,*(undefined4 *)(lVar4 + 0xb8),iVar15 + 1,0);
        sqlite3VdbeAddOp3(lVar5,0x7e,*(undefined4 *)(lVar4 + 0xb8),iVar15,iVar15 + 1);
      }
      exprListDeleteNN(lVar3,piVar11);
      *(undefined1 *)((long)param_1 + 0xc4) = 0;
      param_1[0x15] = 0;
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

