
void codeReturningTrigger(long *param_1,long param_2,long param_3,uint param_4)

{
  int iVar1;
  undefined4 uVar2;
  byte bVar3;
  char cVar4;
  int iVar5;
  usize uVar6;
  undefined8 *puVar7;
  ____u8 puVar8;
  undefined8 uVar9;
  char *pcVar10;
  long lVar11;
  int *piVar12;
  undefined4 *puVar13;
  int *piVar14;
  long lVar15;
  uint *puVar16;
  long lVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  uint *puVar21;
  int iVar22;
  uint uVar23;
  c_char *pcVar24;
  ulong uVar25;
  long lVar26;
  long *local_1b0;
  undefined8 uStack_1a8;
  ulong local_1a0;
  undefined8 uStack_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 local_180;
  undefined8 local_170;
  undefined8 uStack_168;
  undefined8 uStack_160;
  undefined8 uStack_158;
  undefined8 local_150;
  long lStack_148;
  undefined8 uStack_140;
  undefined8 uStack_138;
  undefined8 local_130;
  undefined8 uStack_128;
  undefined8 uStack_120;
  undefined8 uStack_118;
  undefined8 local_110;
  undefined8 uStack_108;
  undefined8 local_100;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  long local_d0;
  undefined8 *puStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  
  lVar19 = param_1[0x16];
  lVar11 = param_1[2];
  local_100 = 0;
  lVar17 = *param_1;
  uStack_e8 = 0;
  local_f0 = 0;
  uStack_d8 = 0;
  uStack_e0 = 0;
  puStack_c8 = (undefined8 *)0x0;
  local_d0 = 0;
  uStack_b8 = 0;
  uStack_c0 = 0;
  uStack_a8 = 0;
  local_b0 = 0;
  uStack_98 = 0;
  uStack_a0 = 0;
  uStack_88 = 0;
  local_90 = 0;
  uStack_78 = 0;
  uStack_80 = 0;
  uStack_168 = 0;
  local_170 = 0;
  uStack_158 = 0;
  uStack_160 = 0;
  lStack_148 = 0;
  local_150 = 0;
  uStack_138 = 0;
  uStack_140 = 0;
  uStack_128 = 0;
  local_130 = 0;
  uStack_118 = 0;
  uStack_120 = 0;
  uStack_108 = 0;
  local_110 = 0;
  local_d0 = sqlite3ExprListDup(lVar17,*(undefined8 *)(lVar19 + 8),0);
  puStack_c8 = &local_170;
  local_170 = CONCAT44(local_170._4_4_,1);
  uStack_128 = CONCAT44(uStack_128._4_4_,0xffffffff);
  lStack_148 = param_3;
  sqlite3SelectPrep(param_1,&local_f0,0);
  if ((*(char *)(lVar17 + 99) == '\0') && ((int)param_1[6] == 0)) {
    sqlite3GenerateColumnNames(param_1,&local_f0);
  }
  if (local_d0 != 0) {
    exprListDeleteNN(lVar17);
  }
  piVar12 = *(int **)(lVar19 + 8);
  if (0 < *piVar12) {
    lVar26 = *param_1;
    lVar18 = 0;
    puVar21 = (uint *)0x0;
    do {
      piVar14 = piVar12 + lVar18 * 6 + 2;
      pcVar10 = *(char **)piVar14;
      if (pcVar10 != (char *)0x0) {
        if (*pcVar10 != -0x4d) {
          if ((*pcVar10 != -0x74) || (**(char **)(pcVar10 + 0x18) != -0x4d)) {
            uVar9 = exprDup(lVar26,pcVar10,0,0);
            if (puVar21 == (uint *)0x0) {
              puVar21 = (uint *)sqlite3ExprListAppendNew(*param_1,uVar9);
LAB_010da8e8:
              cVar4 = *(char *)(lVar26 + 99);
            }
            else {
              uVar23 = *puVar21;
              if ((int)puVar21[1] <= (int)uVar23) {
                puVar21 = (uint *)sqlite3ExprListAppendGrow(*param_1,puVar21);
                goto LAB_010da8e8;
              }
              *puVar21 = uVar23 + 1;
              (puVar21 + (long)(int)uVar23 * 6 + 4)[0] = 0;
              (puVar21 + (long)(int)uVar23 * 6 + 4)[1] = 0;
              (puVar21 + (long)(int)uVar23 * 6 + 6)[0] = 0;
              (puVar21 + (long)(int)uVar23 * 6 + 6)[1] = 0;
              *(undefined8 *)(puVar21 + (long)(int)uVar23 * 6 + 2) = uVar9;
              cVar4 = *(char *)(lVar26 + 99);
            }
            if ((cVar4 == '\0') && (pcVar24 = *(c_char **)(piVar14 + 2), pcVar24 != (c_char *)0x0))
            {
              uVar23 = *puVar21;
              uVar6 = strlen(pcVar24);
              puVar8 = (____u8)sqlite3DbMallocRawNN(lVar26,uVar6 + 1);
              if (puVar8 != (____u8)0x0) {
                memcpyFast(puVar8,pcVar24,uVar6 + 1);
              }
              *(____u8 *)(puVar21 + (long)(int)uVar23 * 6 + -2) = puVar8;
              *(byte *)((long)puVar21 + (long)(int)uVar23 * 0x18 + 1) =
                   *(byte *)((long)puVar21 + (long)(int)uVar23 * 0x18 + 1) & 0xfc |
                   *(byte *)((long)piVar14 + 0x11) & 3;
            }
            goto LAB_010da69c;
          }
          sqlite3ErrorMsg(param_1,"RETURNING may not use \"TABLE.*\" wildcards");
        }
        if (0 < *(short *)(param_3 + 0x36)) {
          lVar20 = 0;
          lVar15 = 0;
          do {
            puVar7 = (undefined8 *)(*(long *)(param_3 + 8) + lVar20);
            if ((*(ushort *)((long)puVar7 + 0xe) >> 1 & 1) == 0) {
              pcVar24 = (c_char *)*puVar7;
              if (pcVar24 == (c_char *)0x0) {
                uVar6 = 0;
              }
              else {
                uVar6 = strlen(pcVar24);
                uVar6 = uVar6 & 0x3fffffff;
              }
              puVar7 = (undefined8 *)sqlite3DbMallocRawNN(lVar26,uVar6 + 0x49);
              if (puVar7 != (undefined8 *)0x0) {
                puVar7[8] = 0;
                puVar7[1] = 0;
                *puVar7 = 0;
                puVar7[3] = 0;
                puVar7[2] = 0;
                *(undefined1 *)puVar7 = 0x3b;
                puVar7[5] = 0;
                puVar7[4] = 0;
                puVar7[7] = 0;
                puVar7[6] = 0;
                *(undefined2 *)((long)puVar7 + 0x32) = 0xffff;
                puVar7[1] = puVar7 + 9;
                if (uVar6 != 0) {
                  memcpyFast((____u8)(puVar7 + 9),pcVar24,uVar6);
                }
                *(undefined1 *)((long)(puVar7 + 9) + uVar6) = 0;
                *(undefined4 *)(puVar7 + 5) = 1;
              }
              if (puVar21 == (uint *)0x0) {
                puVar21 = (uint *)sqlite3ExprListAppendNew(*param_1,puVar7);
LAB_010da828:
                cVar4 = *(char *)(lVar26 + 99);
              }
              else {
                uVar23 = *puVar21;
                if ((int)puVar21[1] <= (int)uVar23) {
                  puVar21 = (uint *)sqlite3ExprListAppendGrow(*param_1,puVar21,puVar7);
                  goto LAB_010da828;
                }
                *puVar21 = uVar23 + 1;
                (puVar21 + (long)(int)uVar23 * 6 + 4)[0] = 0;
                (puVar21 + (long)(int)uVar23 * 6 + 4)[1] = 0;
                (puVar21 + (long)(int)uVar23 * 6 + 6)[0] = 0;
                (puVar21 + (long)(int)uVar23 * 6 + 6)[1] = 0;
                *(undefined8 **)(puVar21 + (long)(int)uVar23 * 6 + 2) = puVar7;
                cVar4 = *(char *)(lVar26 + 99);
              }
              if (cVar4 == '\0') {
                uVar23 = *puVar21;
                pcVar24 = *(c_char **)(*(long *)(param_3 + 8) + lVar20);
                if (pcVar24 == (c_char *)0x0) {
                  puVar8 = (____u8)0x0;
                }
                else {
                  uVar6 = strlen(pcVar24);
                  puVar8 = (____u8)sqlite3DbMallocRawNN(lVar26,uVar6 + 1);
                  if (puVar8 != (____u8)0x0) {
                    memcpyFast(puVar8,pcVar24,uVar6 + 1);
                  }
                }
                bVar3 = *(byte *)((long)puVar21 + (long)(int)uVar23 * 0x18 + 1);
                *(____u8 *)(puVar21 + (long)(int)uVar23 * 6 + -2) = puVar8;
                *(byte *)((long)puVar21 + (long)(int)uVar23 * 0x18 + 1) = bVar3 & 0xfc;
              }
            }
            lVar15 = lVar15 + 1;
            lVar20 = lVar20 + 0x10;
          } while (lVar15 < *(short *)(param_3 + 0x36));
        }
      }
LAB_010da69c:
      lVar18 = lVar18 + 1;
    } while (lVar18 < *piVar12);
    if (puVar21 != (uint *)0x0) {
      local_180 = 0;
      uStack_198 = 0;
      uStack_190 = 0;
      uStack_1a8 = 0;
      if (*(int *)(lVar19 + 0xbc) == 0) {
        iVar5 = *(int *)((long)param_1 + 0x34);
        uVar23 = *puVar21;
        *(int *)((long)param_1 + 0x34) = iVar5 + 1;
        *(int *)(lVar19 + 0xb8) = iVar5;
        *(uint *)(lVar19 + 0xbc) = uVar23;
      }
      local_1a0 = (ulong)param_4;
      local_188 = 0x400;
      *(undefined1 *)((long)param_1 + 0xc4) = *(undefined1 *)(param_2 + 0x10);
      param_1[0x15] = param_3;
      local_1b0 = param_1;
      iVar5 = sqlite3ResolveExprListNames(&local_1b0,puVar21);
      if (iVar5 == 0) {
        uVar23 = *puVar21;
        uVar25 = (ulong)uVar23;
        iVar5 = (int)param_1[7] + 1;
        *(uint *)(param_1 + 7) = uVar23 + (int)param_1[7] + 2;
        *(int *)(lVar19 + 0xc0) = iVar5;
        if ((int)uVar23 < 1) {
          uVar23 = 0;
        }
        else {
          puVar16 = puVar21 + 2;
          iVar22 = iVar5;
          do {
            sqlite3ExprCodeFactorable(param_1,*(undefined8 *)puVar16,iVar22);
            uVar25 = uVar25 - 1;
            iVar22 = iVar22 + 1;
            puVar16 = puVar16 + 6;
          } while (uVar25 != 0);
        }
        iVar22 = uVar23 + iVar5;
        iVar1 = *(int *)(lVar11 + 0x98);
        if (iVar1 < *(int *)(lVar11 + 0x9c)) {
          puVar13 = (undefined4 *)(*(long *)(lVar11 + 0x90) + (long)iVar1 * 0x18);
          *(int *)(lVar11 + 0x98) = iVar1 + 1;
          *puVar13 = 0x5f;
          puVar13[1] = iVar5;
          puVar13[2] = uVar23;
          puVar13[3] = iVar22;
          *(undefined8 *)(puVar13 + 4) = 0;
        }
        else {
          growOp3(lVar11,0x5f,iVar5,uVar23,iVar22);
        }
        iVar1 = *(int *)(lVar11 + 0x98);
        iVar5 = iVar22 + 1;
        uVar2 = *(undefined4 *)(lVar19 + 0xb8);
        if (iVar1 < *(int *)(lVar11 + 0x9c)) {
          puVar13 = (undefined4 *)(*(long *)(lVar11 + 0x90) + (long)iVar1 * 0x18);
          *(int *)(lVar11 + 0x98) = iVar1 + 1;
          *puVar13 = 0x7d;
          puVar13[1] = uVar2;
          puVar13[2] = iVar5;
          puVar13[3] = 0;
          *(undefined8 *)(puVar13 + 4) = 0;
        }
        else {
          growOp3(lVar11,0x7d,uVar2,iVar22 + 1,0);
        }
        iVar1 = *(int *)(lVar11 + 0x98);
        uVar2 = *(undefined4 *)(lVar19 + 0xb8);
        if (iVar1 < *(int *)(lVar11 + 0x9c)) {
          puVar13 = (undefined4 *)(*(long *)(lVar11 + 0x90) + (long)iVar1 * 0x18);
          *(int *)(lVar11 + 0x98) = iVar1 + 1;
          *puVar13 = 0x7e;
          puVar13[1] = uVar2;
          puVar13[2] = iVar22;
          puVar13[3] = iVar5;
          *(undefined8 *)(puVar13 + 4) = 0;
        }
        else {
          growOp3(lVar11,0x7e,uVar2,iVar22,iVar5);
        }
      }
      exprListDeleteNN(lVar17,puVar21);
      *(undefined1 *)((long)param_1 + 0xc4) = 0;
      param_1[0x15] = 0;
    }
  }
  return;
}

