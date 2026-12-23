
/* WARNING: Removing unreachable block (ram,0x010c90bc) */

void exprAnalyze(undefined8 param_1,undefined8 *param_2,int param_3)

{
  undefined2 uVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  uint uVar5;
  ulong uVar6;
  ulong uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  usize uVar10;
  byte *pbVar11;
  char *pcVar12;
  byte bVar13;
  char cVar14;
  ushort uVar15;
  short sVar16;
  undefined **ppuVar17;
  long lVar18;
  long *plVar19;
  code *pcVar20;
  byte bVar21;
  long *plVar22;
  byte *pbVar23;
  long *plVar24;
  ushort uVar25;
  long lVar26;
  uint uVar27;
  char *pcVar28;
  byte *pbVar29;
  int *piVar30;
  c_char *s;
  long lVar31;
  long lVar32;
  long lVar33;
  undefined8 *puVar34;
  undefined8 *puVar35;
  short sVar36;
  undefined8 *puVar37;
  char *pcVar38;
  ulong uVar39;
  byte *pbVar40;
  ulong local_b8;
  undefined8 local_80;
  long local_78;
  undefined1 auStack_70 [8];
  undefined4 local_68;
  int iStack_64;
  
  puVar37 = (undefined8 *)*param_2;
  local_80 = 0;
  local_78 = 0;
  plVar22 = (long *)*puVar37;
  lVar31 = *plVar22;
  if (*(char *)(lVar31 + 99) != '\0') {
    return;
  }
  puVar34 = (undefined8 *)(param_2[4] + (long)param_3 * 0x38);
  pbVar29 = (byte *)*puVar34;
  if (*(long *)(pbVar29 + 0x10) == 0) {
    uVar6 = 0;
  }
  else {
    uVar6 = sqlite3WhereExprUsageNN(puVar37 + 0x4a);
  }
  bVar21 = *pbVar29;
  if (bVar21 == 0x32) {
    uVar39 = 0;
  }
  else if (bVar21 == 0x31) {
    iVar2 = sqlite3ExprCheckIN(plVar22,pbVar29);
    if (iVar2 != 0) {
      return;
    }
    piVar30 = *(int **)(pbVar29 + 0x20);
    if ((pbVar29[5] >> 3 & 1) == 0) {
      if ((piVar30 == (int *)0x0) || (iVar2 = *piVar30, iVar2 < 1)) goto LAB_010c8b4c;
      lVar32 = 0;
      uVar39 = 0;
      lVar33 = 8;
      do {
        if (*(long *)((long)piVar30 + lVar33) != 0) {
          uVar7 = sqlite3WhereExprUsageNN(puVar37 + 0x4a);
          iVar2 = *piVar30;
          uVar39 = uVar7 | uVar39;
        }
        lVar32 = lVar32 + 1;
        lVar33 = lVar33 + 0x18;
      } while (lVar32 < iVar2);
    }
    else {
      uVar39 = exprSelectUsage(puVar37 + 0x4a,piVar30);
    }
  }
  else if (*(long *)(pbVar29 + 0x18) == 0) {
LAB_010c8b4c:
    uVar39 = 0;
  }
  else {
    uVar39 = sqlite3WhereExprUsageNN(puVar37 + 0x4a);
  }
  puVar34[5] = uVar39;
  *(int *)(puVar37 + 0x4a) = 0;
  uVar39 = sqlite3WhereExprUsageNN(puVar37 + 0x4a,pbVar29);
  if (*(int *)(puVar37 + 0x4a) != 0) {
    *(ushort *)((long)puVar34 + 0x12) = *(ushort *)((long)puVar34 + 0x12) | 0x1000;
  }
  uVar27 = *(uint *)(pbVar29 + 4);
  if ((uVar27 & 1) != 0) {
    if (0 < (int)*(uint *)((long)puVar37 + 0x254)) {
      uVar7 = 0;
      do {
        if (*(int *)((long)puVar37 + uVar7 * 4 + 600) == *(int *)(pbVar29 + 0x34)) {
          local_b8 = 1L << (uVar7 & 0x3f);
          uVar39 = local_b8 | uVar39;
          if (uVar39 >> 1 < local_b8) {
            local_b8 = local_b8 - 1;
            goto LAB_010c8bdc;
          }
          break;
        }
        uVar7 = uVar7 + 1;
      } while (*(uint *)((long)puVar37 + 0x254) != uVar7);
    }
    sqlite3ErrorMsg(plVar22,"ON clause references tables to its right");
    return;
  }
  local_b8 = 0;
LAB_010c8bdc:
  uVar5 = (uint)bVar21;
  puVar34[6] = uVar39;
  *(undefined2 *)((long)puVar34 + 0x14) = 0;
  puVar34[3] = 0xffffffffffffffff;
  if ((uVar5 < 0x3a) && ((1L << ((ulong)bVar21 & 0x3f) & 0x3e6200000000000U) != 0)) {
    pbVar40 = *(byte **)(pbVar29 + 0x10);
    while ((pbVar40 != (byte *)0x0 && ((pbVar40[5] >> 4 & 1) != 0))) {
      pbVar40 = *(byte **)(pbVar40 + 0x10);
    }
    pcVar38 = *(char **)(pbVar29 + 0x18);
    while ((pcVar38 != (char *)0x0 && (((byte)pcVar38[5] >> 4 & 1) != 0))) {
      pcVar38 = *(char **)(pcVar38 + 0x10);
    }
    uVar25 = 0x1fff;
    if ((puVar34[5] & uVar6) != 0) {
      uVar25 = 0x800;
    }
    if (0 < (int)*(uint *)((long)puVar34 + 0x24)) {
      pbVar40 = *(byte **)(*(long *)(pbVar40 + 0x20) + (ulong)*(uint *)((long)puVar34 + 0x24) * 0x18
                          + -0x10);
    }
    bVar13 = *pbVar40;
    uVar27 = (uint)bVar21;
    pbVar11 = pbVar40;
    if (uVar5 - 0x36 < 4) {
      if (bVar13 == 0xb0) {
        pbVar11 = *(byte **)(*(long *)(pbVar40 + 0x20) + 8);
        bVar13 = *pbVar11;
      }
      if (bVar13 != 0xa6) goto LAB_010c8d0c;
LAB_010c8ca4:
      local_68 = *(undefined4 *)(pbVar11 + 0x2c);
      iStack_64 = (int)*(short *)(pbVar11 + 0x30);
LAB_010c8d44:
      *(undefined4 *)((long)puVar34 + 0x1c) = local_68;
      *(int *)(puVar34 + 4) = iStack_64;
      if (uVar5 == 0x2d) {
        uVar15 = 0x80;
      }
      else if (uVar27 == 0x31) {
        uVar15 = 1;
      }
      else if (uVar27 == 0x32) {
        uVar15 = 0x100;
      }
      else {
        uVar15 = (ushort)(2 << (ulong)(uVar27 - 0x35 & 0x1f));
      }
      *(ushort *)((long)puVar34 + 0x14) = uVar15 & uVar25;
    }
    else {
      if (bVar13 == 0xa6) goto LAB_010c8ca4;
LAB_010c8d0c:
      if ((uVar6 - 1 < (uVar6 ^ uVar6 - 1)) &&
         (iVar2 = exprMightBeIndexed2(param_1,uVar6,&local_68), iVar2 != 0)) goto LAB_010c8d44;
    }
    if (uVar27 == 0x2d) {
      *(ushort *)((long)puVar34 + 0x12) = *(ushort *)((long)puVar34 + 0x12) | 0x800;
    }
    if (pcVar38 != (char *)0x0) {
      cVar14 = *pcVar38;
      pcVar12 = pcVar38;
      if (uVar5 - 0x36 < 4) {
        if (cVar14 == -0x50) {
          pcVar12 = *(char **)(*(long *)(pcVar38 + 0x20) + 8);
          cVar14 = *pcVar12;
        }
        if (cVar14 != -0x5a) goto LAB_010c8dec;
LAB_010c8dd0:
        local_68 = *(undefined4 *)(pcVar12 + 0x2c);
        iStack_64 = (int)*(short *)(pcVar12 + 0x30);
      }
      else {
        if (cVar14 == -0x5a) goto LAB_010c8dd0;
LAB_010c8dec:
        uVar7 = puVar34[5];
        if (((uVar7 ^ uVar7 - 1) <= uVar7 - 1) ||
           (iVar2 = exprMightBeIndexed2(param_1,uVar7,&local_68), iVar2 == 0)) goto LAB_010c8e6c;
      }
      if (((byte)pcVar38[4] >> 3 & 1) == 0) {
        if (*(int *)((long)puVar34 + 0x1c) < 0) {
          sVar36 = 0;
          puVar35 = puVar34;
          pbVar40 = pbVar29;
        }
        else {
          if (pbVar29 == (byte *)0x0) {
            if (*(char *)(lVar31 + 99) != '\0') {
              return;
            }
            pbVar40 = (byte *)0x0;
          }
          else {
            pbVar40 = (byte *)exprDup(lVar31,pbVar29,0,0);
            if (*(char *)(lVar31 + 99) != '\0') {
              if (pbVar40 == (byte *)0x0) {
                return;
              }
              sqlite3ExprDeleteNN(lVar31,pbVar40);
              return;
            }
          }
          iVar2 = whereClauseInsert(param_2,pbVar40,3);
          if (iVar2 == 0) {
            return;
          }
          puVar35 = (undefined8 *)(param_2[4] + (long)param_3 * 0x38);
          puVar34 = (undefined8 *)(param_2[4] + (long)iVar2 * 0x38);
          uVar1 = *(undefined2 *)(puVar35 + 2);
          cVar14 = *(char *)((long)puVar35 + 0x16);
          *(int *)(puVar34 + 3) = param_3;
          *(undefined2 *)(puVar34 + 2) = uVar1;
          *(char *)((long)puVar35 + 0x16) = cVar14 + '\x01';
          if (uVar27 == 0x2d) {
            *(ushort *)((long)puVar34 + 0x12) = *(ushort *)((long)puVar34 + 0x12) | 0x800;
          }
          *(ushort *)((long)puVar35 + 0x12) = *(ushort *)((long)puVar35 + 0x12) | 8;
          iVar2 = termIsEquivalence(plVar22,pbVar40);
          if (iVar2 == 0) {
            sVar36 = 0;
          }
          else {
            sVar36 = 0x800;
            *(ushort *)((long)puVar35 + 0x14) = *(ushort *)((long)puVar35 + 0x14) | 0x800;
          }
        }
        exprCommute(plVar22,pbVar40);
        *(ulong *)((long)puVar34 + 0x1c) = CONCAT44(iStack_64,local_68);
        puVar34[5] = local_b8 | uVar6;
        puVar34[6] = uVar39;
        bVar21 = *pbVar40;
        if (bVar21 == 0x2d) {
          sVar16 = 0x80;
        }
        else if (bVar21 == 0x31) {
          sVar16 = 1;
        }
        else if (bVar21 == 0x32) {
          sVar16 = 0x100;
        }
        else {
          sVar16 = (short)(2 << (ulong)(bVar21 - 0x35 & 0x1f));
        }
        *(ushort *)((long)puVar34 + 0x14) = sVar16 + sVar36 & uVar25;
        puVar34 = puVar35;
        goto LAB_010c8f14;
      }
    }
LAB_010c8e6c:
    if ((uVar27 == 0x32) && ((*(uint *)(pbVar29 + 4) & 1) == 0)) {
      while( true ) {
        bVar21 = *pbVar40;
        if (1 < bVar21 - 0xac) break;
        pbVar40 = *(byte **)(pbVar40 + 0x10);
      }
      if (bVar21 == 0xaf) {
        bVar21 = pbVar40[2];
      }
      uVar27 = (uint)bVar21;
      if (((uVar27 - 0x98 < 3) || (uVar27 == 0x74)) ||
         (((uVar27 == 0xa6 && (((pbVar40[6] >> 4 & 1) == 0 && (*(long *)(pbVar40 + 0x40) != 0)))) &&
          (((long)*(short *)(pbVar40 + 0x30) < 0 ||
           ((lVar32 = *(long *)(*(long *)(pbVar40 + 0x40) + 8), lVar32 == 0 ||
            ((*(byte *)(lVar32 + (long)*(short *)(pbVar40 + 0x30) * 0x10 + 8) & 0xf) != 0)))))))) {
        *(char **)(pbVar29 + 8) = "false";
        *pbVar29 = 0xa9;
        *(uint *)(pbVar29 + 4) = *(uint *)(pbVar29 + 4) | 0x20000000;
        puVar34[6] = 0;
        *(undefined2 *)((long)puVar34 + 0x14) = 0;
      }
    }
LAB_010c8f14:
    uVar5 = (uint)*pbVar29;
  }
  else {
    bVar21 = *pbVar29;
    uVar5 = (uint)bVar21;
    if (0x32 < bVar21) {
      if (bVar21 == 0x33) {
        pcVar38 = *(char **)(pbVar29 + 0x10);
        if (((*pcVar38 == -0x5a) && ((uVar27 & 1) == 0)) && (-1 < *(short *)(pcVar38 + 0x30))) {
          uVar8 = exprDup(lVar31,pcVar38,0,0);
          puVar35 = (undefined8 *)sqlite3DbMallocRawNN(lVar31,0x48);
          if (puVar35 != (undefined8 *)0x0) {
            puVar35[8] = 0;
            puVar35[1] = 0;
            *puVar35 = 0;
            puVar35[3] = 0;
            puVar35[2] = 0;
            *(undefined1 *)puVar35 = 0x78;
            puVar35[5] = 0;
            puVar35[4] = 0;
            puVar35[7] = 0;
            puVar35[6] = 0;
            *(undefined2 *)((long)puVar35 + 0x32) = 0xffff;
            *(undefined4 *)(puVar35 + 5) = 1;
          }
          uVar8 = sqlite3PExpr(plVar22,0x36,uVar8);
          iVar2 = whereClauseInsert(param_2,uVar8,0x83);
          if (iVar2 != 0) {
            lVar33 = param_2[4] + (long)iVar2 * 0x38;
            *(undefined8 *)(lVar33 + 0x28) = 0;
            *(undefined4 *)(lVar33 + 0x1c) = *(undefined4 *)(pcVar38 + 0x2c);
            sVar36 = *(short *)(pcVar38 + 0x30);
            *(undefined2 *)(lVar33 + 0x14) = 4;
            *(int *)(lVar33 + 0x20) = (int)sVar36;
            puVar34 = (undefined8 *)(param_2[4] + (long)param_3 * 0x38);
            lVar32 = param_2[4] + (long)iVar2 * 0x38;
            uVar1 = *(undefined2 *)(puVar34 + 2);
            cVar14 = *(char *)((long)puVar34 + 0x16);
            *(int *)(lVar32 + 0x18) = param_3;
            *(undefined2 *)(lVar32 + 0x10) = uVar1;
            *(char *)((long)puVar34 + 0x16) = cVar14 + '\x01';
            *(ushort *)((long)puVar34 + 0x12) = *(ushort *)((long)puVar34 + 0x12) | 8;
            *(undefined8 *)(lVar33 + 0x30) = puVar34[6];
          }
        }
      }
      else {
        if (bVar21 != 0xab) goto LAB_010c8f18;
        if (*(char *)(param_2 + 2) == ',') {
          iVar2 = isLikeOrGlob(plVar22,pbVar29,&local_78,(long)&local_80 + 4,&local_80);
          lVar32 = local_78;
          if (iVar2 != 0) {
            lVar33 = *(long *)(*(long *)(pbVar29 + 0x20) + 0x20);
            if (local_78 == 0) {
              lVar26 = 0;
            }
            else {
              lVar26 = exprDup(lVar31,local_78,0,0);
            }
            iVar2 = (int)local_80;
            if (((int)local_80 != 0) && (*(char *)(*plVar22 + 99) == '\0')) {
              *(ushort *)((long)puVar34 + 0x12) = *(ushort *)((long)puVar34 + 0x12) | 0x400;
              pbVar40 = *(byte **)(lVar32 + 8);
              bVar21 = *pbVar40;
              if (bVar21 != 0) {
                lVar18 = 0;
                do {
                  *pbVar40 = bVar21 & (~sqlite3CtypeMap[bVar21] | 0xdf);
                  *(undefined1 *)(*(long *)(lVar26 + 8) + lVar18) = sqlite3UpperToLower[bVar21];
                  lVar18 = lVar18 + 1;
                  pbVar40 = (byte *)(lVar18 + *(long *)(lVar32 + 8));
                  bVar21 = *pbVar40;
                } while (bVar21 != 0);
              }
            }
            if (*(char *)(lVar31 + 99) == '\0') {
              s = *(c_char **)(lVar26 + 8);
              if (s == (c_char *)0x0) {
                uVar6 = 0;
              }
              else {
                uVar10 = strlen(s);
                uVar6 = uVar10 & 0x3fffffff;
              }
              bVar21 = s[uVar6 - 1];
              if (iVar2 != 0) {
                if (bVar21 == 0x40) {
                  local_80 = local_80 & 0xffffffff;
                }
                bVar21 = sqlite3UpperToLower[bVar21];
              }
              s[uVar6 - 1] = bVar21 + 1;
            }
            pcVar38 = "BINARY";
            if (iVar2 != 0) {
              pcVar38 = "NOCASE";
            }
            if (lVar33 == 0) {
              uVar8 = 0;
            }
            else {
              uVar8 = exprDup(lVar31,lVar33,0,0);
            }
            uVar8 = sqlite3ExprAddCollateString(plVar22,uVar8,pcVar38);
            lVar32 = sqlite3PExpr(plVar22,0x39,uVar8,lVar32);
            if (lVar32 != 0) {
              *(uint *)(lVar32 + 4) = *(uint *)(lVar32 + 4) | *(uint *)(pbVar29 + 4) & 1;
              *(undefined4 *)(lVar32 + 0x34) = *(undefined4 *)(pbVar29 + 0x34);
            }
            iVar2 = whereClauseInsert(param_2,lVar32,0x103);
            exprAnalyze(param_1,param_2,iVar2);
            if (lVar33 == 0) {
              uVar8 = 0;
            }
            else {
              uVar8 = exprDup(lVar31,lVar33,0,0);
            }
            uVar8 = sqlite3ExprAddCollateString(plVar22,uVar8,pcVar38);
            lVar32 = sqlite3PExpr(plVar22,0x38,uVar8,lVar26);
            if (lVar32 != 0) {
              *(uint *)(lVar32 + 4) = *(uint *)(lVar32 + 4) | *(uint *)(pbVar29 + 4) & 1;
              *(undefined4 *)(lVar32 + 0x34) = *(undefined4 *)(pbVar29 + 0x34);
            }
            iVar4 = whereClauseInsert(param_2,lVar32,0x103);
            exprAnalyze(param_1,param_2,iVar4);
            lVar32 = param_2[4];
            puVar34 = (undefined8 *)(lVar32 + (long)param_3 * 0x38);
            if (local_80._4_4_ != 0) {
              lVar33 = lVar32 + (long)iVar2 * 0x38;
              uVar1 = *(undefined2 *)(puVar34 + 2);
              lVar32 = lVar32 + (long)iVar4 * 0x38;
              cVar14 = *(char *)((long)puVar34 + 0x16);
              *(int *)(lVar33 + 0x18) = param_3;
              *(undefined2 *)(lVar33 + 0x10) = uVar1;
              *(int *)(lVar32 + 0x18) = param_3;
              *(undefined2 *)(lVar32 + 0x10) = uVar1;
              *(char *)((long)puVar34 + 0x16) = cVar14 + '\x02';
            }
          }
        }
      }
      goto LAB_010c8f14;
    }
    if (bVar21 == 0x2b) {
      exprAnalyzeOrTerm(param_1,param_2,param_3);
      puVar34 = (undefined8 *)(param_2[4] + (long)param_3 * 0x38);
      goto LAB_010c8f14;
    }
    if (bVar21 == 0x30) {
      if (*(char *)(param_2 + 2) == ',') {
        lVar32 = *(long *)(pbVar29 + 0x20);
        if (*(long *)(pbVar29 + 0x10) == 0) {
          uVar8 = 0;
        }
        else {
          uVar8 = exprDup(lVar31,*(long *)(pbVar29 + 0x10),0,0);
        }
        lVar33 = *(long *)(lVar32 + 8);
        if (lVar33 == 0) {
          uVar9 = 0;
        }
        else {
          uVar9 = exprDup(lVar31,lVar33,0,0);
        }
        lVar33 = sqlite3PExpr(plVar22,0x39,uVar8,uVar9);
        if (lVar33 != 0) {
          *(uint *)(lVar33 + 4) = *(uint *)(lVar33 + 4) | *(uint *)(pbVar29 + 4) & 1;
          *(undefined4 *)(lVar33 + 0x34) = *(undefined4 *)(pbVar29 + 0x34);
        }
        iVar2 = whereClauseInsert(param_2,lVar33,3);
        exprAnalyze(param_1,param_2,iVar2);
        lVar26 = param_2[4] + (long)param_3 * 0x38;
        lVar33 = param_2[4] + (long)iVar2 * 0x38;
        uVar1 = *(undefined2 *)(lVar26 + 0x10);
        cVar14 = *(char *)(lVar26 + 0x16);
        *(int *)(lVar33 + 0x18) = param_3;
        *(undefined2 *)(lVar33 + 0x10) = uVar1;
        *(char *)(lVar26 + 0x16) = cVar14 + '\x01';
        if (*(long *)(pbVar29 + 0x10) == 0) {
          uVar8 = 0;
        }
        else {
          uVar8 = exprDup(lVar31,*(long *)(pbVar29 + 0x10),0,0);
        }
        lVar32 = *(long *)(lVar32 + 0x20);
        if (lVar32 == 0) {
          uVar9 = 0;
        }
        else {
          uVar9 = exprDup(lVar31,lVar32,0,0);
        }
        lVar32 = sqlite3PExpr(plVar22,0x37,uVar8,uVar9);
        if (lVar32 != 0) {
          *(uint *)(lVar32 + 4) = *(uint *)(lVar32 + 4) | *(uint *)(pbVar29 + 4) & 1;
          *(undefined4 *)(lVar32 + 0x34) = *(undefined4 *)(pbVar29 + 0x34);
        }
        iVar2 = whereClauseInsert(param_2,lVar32,3);
        exprAnalyze(param_1,param_2,iVar2);
        puVar34 = (undefined8 *)(param_2[4] + (long)param_3 * 0x38);
        lVar32 = param_2[4] + (long)iVar2 * 0x38;
        uVar1 = *(undefined2 *)(puVar34 + 2);
        cVar14 = *(char *)((long)puVar34 + 0x16);
        *(int *)(lVar32 + 0x18) = param_3;
        *(undefined2 *)(lVar32 + 0x10) = uVar1;
        *(char *)((long)puVar34 + 0x16) = cVar14 + '\x01';
      }
      goto LAB_010c8f14;
    }
  }
LAB_010c8f18:
  if (uVar5 == 0x35) {
LAB_010c8f30:
    pcVar38 = *(char **)(pbVar29 + 0x10);
    cVar14 = *pcVar38;
    if (cVar14 == -0x51) {
      cVar14 = pcVar38[2];
    }
    pcVar12 = pcVar38;
    if (cVar14 == -0x50) {
LAB_010c8f5c:
      iVar2 = **(int **)(pcVar12 + 0x20);
      if (1 < iVar2) {
        pcVar12 = *(char **)(pbVar29 + 0x18);
        cVar14 = *pcVar12;
        if (cVar14 == -0x51) {
          cVar14 = pcVar12[2];
        }
        pcVar28 = pcVar12;
        if (cVar14 != -0x50) {
          if (cVar14 != -0x77) goto LAB_010c9060;
          pcVar28 = *(char **)(pcVar12 + 0x20);
        }
        if (((**(int **)(pcVar28 + 0x20) == iVar2) &&
            ((((byte)pcVar38[5] >> 3 & 1) == 0 || (((byte)pcVar12[5] >> 3 & 1) == 0)))) &&
           (*(char *)(param_2 + 2) == ',')) {
          iVar4 = 0;
          do {
            uVar8 = sqlite3ExprForVectorField(plVar22,*(undefined8 *)(pbVar29 + 0x10),iVar4,iVar2);
            uVar9 = sqlite3ExprForVectorField(plVar22,*(undefined8 *)(pbVar29 + 0x18),iVar4,iVar2);
            lVar31 = sqlite3PExpr(plVar22,*pbVar29,uVar8,uVar9);
            if (lVar31 != 0) {
              *(uint *)(lVar31 + 4) = *(uint *)(lVar31 + 4) | *(uint *)(pbVar29 + 4) & 1;
              *(undefined4 *)(lVar31 + 0x34) = *(undefined4 *)(pbVar29 + 0x34);
            }
            uVar3 = whereClauseInsert(param_2,lVar31,1);
            exprAnalyze(param_1,param_2,uVar3);
            iVar4 = iVar4 + 1;
          } while (iVar2 != iVar4);
          lVar31 = param_2[4] + (long)param_3 * 0x38;
          *(undefined2 *)(lVar31 + 0x14) = 0;
          *(ushort *)(lVar31 + 0x12) = *(ushort *)(lVar31 + 0x12) | 6;
          goto LAB_010c9b04;
        }
      }
    }
    else if (cVar14 == -0x77) {
      pcVar12 = *(char **)(pcVar38 + 0x20);
      goto LAB_010c8f5c;
    }
LAB_010c9060:
    if (uVar5 == 0x31) {
LAB_010c9068:
      if (((((*(int *)((long)puVar34 + 0x24) == 0) &&
            (pcVar38 = *(char **)(pbVar29 + 0x10), *pcVar38 == -0x50)) &&
           ((pbVar29[5] >> 3 & 1) != 0)) &&
          ((*(long *)(*(long *)(pbVar29 + 0x20) + 0x50) == 0 &&
           (*(long *)(*(long *)(pbVar29 + 0x20) + 0x70) == 0)))) && (*(char *)(param_2 + 2) == ','))
      {
        cVar14 = -0x50;
        iVar2 = 1;
LAB_010c9294:
        if (cVar14 == -0x50) {
LAB_010c92a8:
          iVar4 = **(int **)(pcVar38 + 0x20);
        }
        else {
          if (cVar14 == -0x77) {
            pcVar38 = *(char **)(pcVar38 + 0x20);
            goto LAB_010c92a8;
          }
          iVar4 = 1;
        }
        if (iVar2 + -1 < iVar4) {
          iVar4 = whereClauseInsert(param_2,pbVar29,2);
          *(int *)(param_2[4] + (long)iVar4 * 0x38 + 0x24) = iVar2;
          exprAnalyze(param_1,param_2,iVar4);
          iVar2 = iVar2 + 1;
          lVar32 = param_2[4] + (long)param_3 * 0x38;
          lVar31 = param_2[4] + (long)iVar4 * 0x38;
          uVar1 = *(undefined2 *)(lVar32 + 0x10);
          cVar14 = *(char *)(lVar32 + 0x16);
          *(int *)(lVar31 + 0x18) = param_3;
          *(undefined2 *)(lVar31 + 0x10) = uVar1;
          *(char *)(lVar32 + 0x16) = cVar14 + '\x01';
          pcVar38 = *(char **)(pbVar29 + 0x10);
          cVar14 = *pcVar38;
          if (cVar14 == -0x51) {
            cVar14 = pcVar38[2];
          }
          goto LAB_010c9294;
        }
        goto LAB_010c9b04;
      }
    }
  }
  else {
    if (uVar5 == 0x31) goto LAB_010c9068;
    if (uVar5 == 0x2d) goto LAB_010c8f30;
  }
  if (*(char *)(param_2 + 2) != ',') goto LAB_010c9b04;
  if ((uVar5 - 0x33 < 2) || (uVar5 == 0xaa)) {
    pcVar38 = *(char **)(pbVar29 + 0x10);
    pcVar12 = *(char **)(pbVar29 + 0x18);
    if (*pcVar38 == -0x5a) {
      uVar27 = 0;
      if (*(long *)(pcVar38 + 0x40) != 0) {
        uVar27 = (uint)(*(char *)(*(long *)(pcVar38 + 0x40) + 0x3f) == '\x01');
      }
    }
    else {
      uVar27 = 0;
    }
    pcVar28 = pcVar38;
    if (pcVar12 == (char *)0x0) {
      pcVar12 = (char *)0x0;
    }
    else if (((*pcVar12 == -0x5a) && (*(long *)(pcVar12 + 0x40) != 0)) &&
            (*(char *)(*(long *)(pcVar12 + 0x40) + 0x3f) == '\x01')) {
      uVar27 = uVar27 + 1;
      pcVar28 = pcVar12;
      pcVar12 = pcVar38;
    }
    if (uVar5 == 0xaa) {
      uVar5 = 0x45;
    }
    else if (uVar5 == 0x34) {
      uVar5 = 0x44;
    }
    else if (uVar5 == 0x33) {
      uVar5 = 0x46;
    }
    else {
      uVar5 = 0;
    }
    if (uVar27 == 0) goto LAB_010c9b04;
  }
  else {
    if (((uVar5 != 0xab) || (piVar30 = *(int **)(pbVar29 + 0x20), piVar30 == (int *)0x0)) ||
       (*piVar30 != 2)) goto LAB_010c9b04;
    pcVar28 = *(char **)(piVar30 + 8);
    if (((*pcVar28 == -0x5a) && (*(long *)(pcVar28 + 0x40) != 0)) &&
       (*(char *)(*(long *)(pcVar28 + 0x40) + 0x3f) == '\x01')) {
      pbVar23 = *(byte **)(pbVar29 + 8);
      pbVar11 = (byte *)0x10030fc;
      ppuVar17 = &isAuxiliaryVtabOperator_aOp;
      pbVar40 = pbVar23;
      do {
        uVar27 = (uint)*pbVar40;
        if (uVar27 == *pbVar11) {
          if (uVar27 == 0) goto LAB_010c9654;
        }
        else if (sqlite3UpperToLower[uVar27] != sqlite3UpperToLower[(uint)*pbVar11])
        goto code_r0x010c92f4;
        pbVar40 = pbVar40 + 1;
        pbVar11 = pbVar11 + 1;
      } while( true );
    }
LAB_010c9a88:
    pcVar28 = *(char **)(piVar30 + 2);
    if (((*pcVar28 != -0x5a) || (lVar32 = *(long *)(pcVar28 + 0x40), lVar32 == 0)) ||
       (*(char *)(lVar32 + 0x3f) != '\x01')) goto LAB_010c9b04;
    plVar19 = (long *)(lVar32 + 0x50);
    do {
      plVar24 = (long *)*plVar19;
      plVar19 = plVar24 + 5;
    } while (*plVar24 != lVar31);
    pcVar20 = *(code **)(*(long *)plVar24[2] + 0x90);
    if ((pcVar20 == (code *)0x0) ||
       (uVar5 = (*pcVar20)((long *)plVar24[2],2,*(undefined8 *)(pbVar29 + 8),&local_68,auStack_70),
       (int)uVar5 < 0x96)) goto LAB_010c9b04;
    pcVar12 = *(char **)(piVar30 + 8);
    uVar27 = 1;
  }
LAB_010c937c:
  uVar27 = uVar27 + 1;
  do {
    pcVar38 = pcVar28;
    if (pcVar12 == (char *)0x0) {
      uVar6 = 0;
      if (pcVar38 != (char *)0x0) goto LAB_010c9438;
LAB_010c944c:
      if (pcVar12 == (char *)0x0) {
        lVar32 = 0;
      }
      else {
        lVar32 = exprDup(lVar31,pcVar12,0,0);
      }
      puVar34 = (undefined8 *)sqlite3DbMallocRawNN(*plVar22,0x48);
      if (puVar34 == (undefined8 *)0x0) {
        if (lVar32 != 0) {
          sqlite3ExprDeleteNN(*plVar22,lVar32);
        }
      }
      else {
        puVar34[8] = 0;
        puVar34[1] = 0;
        *puVar34 = 0;
        puVar34[3] = 0;
        puVar34[2] = 0;
        *(undefined1 *)puVar34 = 0x2e;
        puVar34[5] = 0;
        puVar34[4] = 0;
        puVar34[7] = 0;
        puVar34[6] = 0;
        *(undefined2 *)((long)puVar34 + 0x32) = 0xffff;
        if (lVar32 != 0) {
          puVar34[3] = lVar32;
          *(uint *)((long)puVar34 + 4) = *(uint *)(lVar32 + 4) & 0x200104;
        }
        exprSetHeight(puVar34);
        if (*(int *)(*plVar22 + 0x94) < *(int *)(puVar34 + 5)) {
          sqlite3ErrorMsg(plVar22,"Expression tree is too large (maximum depth %d)");
        }
        if ((pbVar29[4] & 1) != 0) {
          *(uint *)((long)puVar34 + 4) = *(uint *)((long)puVar34 + 4) | 1;
          *(undefined4 *)((long)puVar34 + 0x34) = *(undefined4 *)(pbVar29 + 0x34);
        }
      }
      iVar2 = whereClauseInsert(param_2,puVar34,3);
      lVar32 = param_2[4] + (long)iVar2 * 0x38;
      *(ulong *)(lVar32 + 0x28) = uVar6;
      *(undefined4 *)(lVar32 + 0x1c) = *(undefined4 *)(pcVar38 + 0x2c);
      sVar36 = *(short *)(pcVar38 + 0x30);
      *(undefined2 *)(lVar32 + 0x14) = 0x40;
      *(char *)(lVar32 + 0x17) = (char)uVar5;
      *(int *)(lVar32 + 0x20) = (int)sVar36;
      lVar26 = param_2[4] + (long)param_3 * 0x38;
      lVar33 = param_2[4] + (long)iVar2 * 0x38;
      uVar1 = *(undefined2 *)(lVar26 + 0x10);
      cVar14 = *(char *)(lVar26 + 0x16);
      *(int *)(lVar33 + 0x18) = param_3;
      *(undefined2 *)(lVar33 + 0x10) = uVar1;
      *(char *)(lVar26 + 0x16) = cVar14 + '\x01';
      *(ushort *)(lVar26 + 0x12) = *(ushort *)(lVar26 + 0x12) | 8;
      *(undefined8 *)(lVar32 + 0x30) = *(undefined8 *)(lVar26 + 0x30);
    }
    else {
      uVar6 = sqlite3WhereExprUsageNN(puVar37 + 0x4a,pcVar12);
      if (pcVar38 == (char *)0x0) goto LAB_010c944c;
LAB_010c9438:
      uVar39 = sqlite3WhereExprUsageNN(puVar37 + 0x4a,pcVar38);
      if ((uVar39 & uVar6) == 0) goto LAB_010c944c;
    }
    uVar27 = uVar27 - 1;
    pcVar28 = pcVar12;
    pcVar12 = pcVar38;
  } while (1 < uVar27);
LAB_010c9b04:
  lVar31 = param_2[4] + (long)param_3 * 0x38;
  *(ulong *)(lVar31 + 0x28) = *(ulong *)(lVar31 + 0x28) | local_b8;
  return;
code_r0x010c92f4:
  pbVar11 = &DAT_010042e0;
  ppuVar17 = (undefined **)&UNK_01107970;
  pbVar40 = pbVar23;
  do {
    bVar21 = *pbVar40;
    if (bVar21 == *pbVar11) {
      if (bVar21 == 0) goto LAB_010c9654;
    }
    else if (sqlite3UpperToLower[bVar21] != sqlite3UpperToLower[*pbVar11]) {
      pbVar11 = (byte *)0x10037b2;
      ppuVar17 = (undefined **)&UNK_01107980;
      pbVar40 = pbVar23;
      break;
    }
    pbVar40 = pbVar40 + 1;
    pbVar11 = pbVar11 + 1;
  } while( true );
LAB_010c9a28:
  uVar27 = (uint)*pbVar40;
  if (uVar27 == *pbVar11) {
    if (uVar27 == 0) goto LAB_010c9654;
  }
  else if (sqlite3UpperToLower[uVar27] != sqlite3UpperToLower[(uint)*pbVar11])
  goto code_r0x010c9a48;
  pbVar40 = pbVar40 + 1;
  pbVar11 = pbVar11 + 1;
  goto LAB_010c9a28;
code_r0x010c9a48:
  pcVar38 = "regexp";
  ppuVar17 = (undefined **)&UNK_01107990;
  do {
    uVar27 = (uint)*pbVar23;
    if (uVar27 == (byte)*pcVar38) {
      if (uVar27 == 0) break;
    }
    else if (sqlite3UpperToLower[uVar27] != sqlite3UpperToLower[(uint)(byte)*pcVar38])
    goto LAB_010c9a88;
    pbVar23 = pbVar23 + 1;
    pcVar38 = pcVar38 + 1;
  } while( true );
LAB_010c9654:
  uVar5 = (uint)*(byte *)(ppuVar17 + 1);
  pcVar12 = *(char **)(piVar30 + 2);
  uVar27 = 1;
  goto LAB_010c937c;
}

