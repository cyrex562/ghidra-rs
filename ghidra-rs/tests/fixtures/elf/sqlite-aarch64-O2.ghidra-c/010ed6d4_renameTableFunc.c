
void renameTableFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  ulong *puVar8;
  char *pcVar9;
  ulong uVar10;
  undefined8 *puVar11;
  long lVar12;
  long **pplVar13;
  undefined8 *puVar14;
  long *plVar15;
  long lVar16;
  long *plVar17;
  long lVar18;
  long lVar19;
  long *plVar20;
  undefined8 uVar21;
  ulong uVar22;
  undefined8 uVar23;
  undefined1 *local_278;
  undefined8 local_270;
  undefined8 uStack_268;
  undefined8 local_260;
  undefined8 uStack_258;
  undefined8 uStack_250;
  undefined8 uStack_248;
  undefined1 *local_240;
  code *pcStack_238;
  code *local_230;
  undefined8 uStack_228;
  undefined8 local_220;
  long **pplStack_218;
  long *local_210;
  undefined8 uStack_208;
  long *local_200;
  undefined8 uStack_1f8;
  undefined1 auStack_1f0 [8];
  long local_1e8;
  uint local_1d8;
  int local_1c0;
  long *local_b8;
  long *local_b0;
  long local_a8;
  long *local_68;
  
  lVar5 = *param_3;
  lVar19 = *(long *)(*param_1 + 0x28);
  if (lVar5 == 0) {
LAB_010ed754:
    uVar21 = 0;
    lVar5 = param_3[3];
    if (lVar5 != 0) goto LAB_010ed760;
LAB_010ed7a8:
    lVar5 = 0;
    lVar6 = param_3[4];
joined_r0x010ed784:
    if (lVar6 == 0) goto LAB_010ed7fc;
LAB_010ed7b4:
    if ((((*(ushort *)(lVar6 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar6 + 10) == '\x01')) {
      lVar6 = *(long *)(lVar6 + 0x10);
      lVar7 = param_3[5];
      goto joined_r0x010ed7d8;
    }
    if ((*(ushort *)(lVar6 + 8) & 1) != 0) goto LAB_010ed7fc;
    lVar6 = valueToText(lVar6,1);
    lVar7 = param_3[5];
    if (lVar7 != 0) goto LAB_010ed808;
LAB_010ed840:
    lVar7 = 0;
  }
  else {
    if ((((*(ushort *)(lVar5 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x01')) {
      uVar21 = *(undefined8 *)(lVar5 + 0x10);
      lVar5 = param_3[3];
    }
    else {
      if ((*(ushort *)(lVar5 + 8) & 1) != 0) goto LAB_010ed754;
      uVar21 = valueToText(lVar5,1);
      lVar5 = param_3[3];
    }
    if (lVar5 == 0) goto LAB_010ed7a8;
LAB_010ed760:
    if ((((*(ushort *)(lVar5 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x01')) {
      lVar5 = *(long *)(lVar5 + 0x10);
      lVar6 = param_3[4];
      goto joined_r0x010ed784;
    }
    if ((*(ushort *)(lVar5 + 8) & 1) != 0) goto LAB_010ed7a8;
    lVar5 = valueToText(lVar5,1);
    lVar6 = param_3[4];
    if (lVar6 != 0) goto LAB_010ed7b4;
LAB_010ed7fc:
    lVar6 = 0;
    lVar7 = param_3[5];
joined_r0x010ed7d8:
    if (lVar7 == 0) goto LAB_010ed840;
LAB_010ed808:
    if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
      lVar7 = *(long *)(lVar7 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar7 + 8) & 1) != 0) goto LAB_010ed840;
      lVar7 = valueToText(lVar7,1);
    }
  }
  puVar8 = (ulong *)param_3[6];
  uVar2 = (ushort)puVar8[1];
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar8[2] == 0)) {
        uVar22 = 0;
      }
      else {
        uVar22 = memIntValue();
      }
    }
    else {
      uVar22 = doubleToInt64(*puVar8);
    }
  }
  else {
    uVar22 = *puVar8;
  }
  if (((lVar5 == 0) || (lVar6 == 0)) || (lVar7 == 0)) {
    return;
  }
  uVar10 = (ulong)*(uint *)(lVar19 + 0x28);
  uVar23 = *(undefined8 *)(lVar19 + 0x1f0);
  *(undefined8 *)(lVar19 + 0x1f0) = 0;
  if (0 < (int)*(uint *)(lVar19 + 0x28)) {
    puVar11 = (undefined8 *)(*(long *)(lVar19 + 0x20) + 8);
    do {
      puVar14 = (undefined8 *)*puVar11;
      if (puVar14 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar14[1] + 8) = *puVar14;
      }
      uVar10 = uVar10 - 1;
      puVar11 = puVar11 + 4;
    } while (uVar10 != 0);
  }
  uStack_208 = 0;
  local_210 = (long *)0x0;
  uStack_1f8 = 0;
  local_200 = (long *)0x0;
  local_200 = (long *)sqlite3FindTable(lVar19,lVar6,uVar21);
  local_240 = auStack_1f0;
  pcStack_238 = renameTableExprCb;
  local_230 = renameTableSelectCb;
  uStack_228 = 0;
  pplStack_218 = &local_210;
  local_220 = 0;
  uVar3 = renameParseSql(auStack_1f0,uVar21,lVar19,lVar5,uVar22 & 0xffffffff);
  if (uVar3 != 0) goto LAB_010edd68;
  uVar3 = (uint)*(ulong *)(lVar19 + 0x30);
  if (local_b8 == (long *)0x0) {
    if (local_b0 == (long *)0x0) {
      lVar12 = *(long *)(local_a8 + 8);
      if (lVar12 != 0) {
        lVar16 = 0;
        do {
          bVar1 = *(byte *)(lVar12 + lVar16);
          if (bVar1 == *(byte *)(lVar6 + lVar16)) {
            if (bVar1 == 0) goto code_r0x010edb8c;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar6 + lVar16)])
          break;
          lVar16 = lVar16 + 1;
        } while( true );
      }
      goto LAB_010edc78;
    }
    lVar6 = *local_b0;
    if ((lVar6 != 0) && (local_68 != (long *)0x0)) {
      if (*local_68 == lVar6) {
        pplVar13 = &local_68;
        plVar15 = local_68;
      }
      else {
        do {
          plVar15 = local_68;
          local_68 = (long *)plVar15[3];
          if (local_68 == (long *)0x0) goto LAB_010edc0c;
        } while (*local_68 != lVar6);
        pplVar13 = (long **)(plVar15 + 3);
        plVar15 = local_68;
      }
      *pplVar13 = (long *)plVar15[3];
      plVar15[3] = (long)local_210;
      uStack_208 = CONCAT44(uStack_208._4_4_,(int)uStack_208 + 1);
      local_210 = plVar15;
    }
LAB_010edc0c:
    if (((uVar3 >> 0x1a & 1) == 0) && (local_b0[9] != 0)) {
      walkExpr(&local_240);
    }
    goto LAB_010edd4c;
  }
  if (*(char *)((long)local_b8 + 0x3f) != '\x02') {
    if (((((uint)((*(ulong *)(lVar19 + 0x30) & 0x4000) == 0) & uVar3 >> 0x1a) == 0) &&
        (*(char *)((long)local_b8 + 0x3f) != '\x01')) && (lVar12 = local_b8[9], lVar12 != 0)) {
      plVar15 = local_210;
      iVar4 = (int)uStack_208;
LAB_010eda4c:
      lVar16 = *(long *)(lVar12 + 0x10);
      if (lVar16 != 0) {
        lVar18 = 0;
        do {
          bVar1 = *(byte *)(lVar16 + lVar18);
          if (bVar1 == *(byte *)(lVar6 + lVar18)) {
            if (bVar1 == 0) goto code_r0x010eda84;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar6 + lVar18)])
          break;
          lVar18 = lVar18 + 1;
        } while( true );
      }
      goto LAB_010eda44;
    }
LAB_010edab8:
    lVar12 = *local_b8;
    if (lVar12 != 0) {
      lVar16 = 0;
      do {
        bVar1 = *(byte *)(lVar6 + lVar16);
        if (bVar1 == *(byte *)(lVar12 + lVar16)) {
          if (bVar1 == 0) goto code_r0x010edaf8;
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar12 + lVar16)])
        break;
        lVar16 = lVar16 + 1;
      } while( true );
    }
    goto LAB_010edd4c;
  }
  if ((uVar3 >> 0x1a & 1) != 0) goto LAB_010edd4c;
  uStack_258 = 0;
  local_260 = 0;
  uStack_248 = 0;
  uStack_250 = 0;
  uStack_268 = 0;
  local_270 = 0;
  *(uint *)(local_b8[8] + 4) = *(uint *)(local_b8[8] + 4) & 0xffdfffff;
  local_278 = auStack_1f0;
  sqlite3SelectPrep(auStack_1f0,local_b8[8],&local_278);
  if (local_1c0 == 0) {
    sqlite3WalkSelect(&local_240,local_b8[8]);
    goto LAB_010edd4c;
  }
  if (local_1d8 == 0) goto LAB_010edd4c;
  goto LAB_010edd6c;
code_r0x010edb8c:
  if ((local_200[0xc] == *(long *)(local_a8 + 0x30)) && (local_68 != (long *)0x0)) {
    plVar15 = local_68;
    if (*local_68 == lVar12) {
      pplVar13 = &local_68;
    }
    else {
      do {
        plVar20 = plVar15;
        plVar15 = (long *)plVar20[3];
        if (plVar15 == (long *)0x0) goto LAB_010edc78;
      } while (*plVar15 != lVar12);
      pplVar13 = (long **)(plVar20 + 3);
    }
    *pplVar13 = (long *)plVar15[3];
    plVar15[3] = (long)local_210;
    uStack_208 = CONCAT44(uStack_208._4_4_,(int)uStack_208 + 1);
    local_210 = plVar15;
  }
LAB_010edc78:
  if ((uVar3 >> 0x1a & 1) == 0) {
    uVar3 = renameResolveTrigger(auStack_1f0);
    if (uVar3 != 0) goto LAB_010edd68;
    renameWalkTrigger(&local_240,local_a8);
    lVar12 = *(long *)(local_a8 + 0x38);
    if (lVar12 != 0) {
      plVar15 = local_210;
      iVar4 = (int)uStack_208;
LAB_010edce0:
      lVar16 = *(long *)(lVar12 + 0x18);
      if (lVar16 != 0) {
        lVar18 = 0;
        do {
          bVar1 = *(byte *)(lVar16 + lVar18);
          if (bVar1 == *(byte *)(lVar6 + lVar18)) {
            if (bVar1 == 0) goto code_r0x010edd18;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar6 + lVar18)])
          break;
          lVar18 = lVar18 + 1;
        } while( true );
      }
      goto LAB_010edcd8;
    }
  }
  goto LAB_010edd4c;
code_r0x010edd18:
  if (local_68 != (long *)0x0) {
    plVar20 = local_68;
    pplVar13 = &local_68;
    if (*local_68 != lVar16) {
      do {
        plVar17 = plVar20;
        plVar20 = (long *)plVar17[3];
        if (plVar20 == (long *)0x0) goto LAB_010edcd8;
      } while (*plVar20 != lVar16);
      pplVar13 = (long **)(plVar17 + 3);
    }
    iVar4 = iVar4 + 1;
    uStack_208 = CONCAT44(uStack_208._4_4_,iVar4);
    *pplVar13 = (long *)plVar20[3];
    plVar20[3] = (long)plVar15;
    plVar15 = plVar20;
    local_210 = plVar20;
  }
LAB_010edcd8:
  lVar12 = *(long *)(lVar12 + 0x50);
  if (lVar12 == 0) goto LAB_010edd4c;
  goto LAB_010edce0;
code_r0x010eda84:
  if (local_68 != (long *)0x0) {
    plVar20 = local_68;
    pplVar13 = &local_68;
    if (*local_68 != lVar16) {
      do {
        plVar17 = plVar20;
        plVar20 = (long *)plVar17[3];
        if (plVar20 == (long *)0x0) goto LAB_010eda44;
      } while (*plVar20 != lVar16);
      pplVar13 = (long **)(plVar17 + 3);
    }
    iVar4 = iVar4 + 1;
    uStack_208 = CONCAT44(uStack_208._4_4_,iVar4);
    *pplVar13 = (long *)plVar20[3];
    plVar20[3] = (long)plVar15;
    plVar15 = plVar20;
    local_210 = plVar20;
  }
LAB_010eda44:
  lVar12 = *(long *)(lVar12 + 8);
  if (lVar12 == 0) goto LAB_010edab8;
  goto LAB_010eda4c;
code_r0x010edaf8:
  local_200 = local_b8;
  if ((uVar3 >> 0x1a & 1) == 0) {
    sqlite3WalkExprList(&local_240,local_b8[4]);
    lVar12 = *local_b8;
  }
  if ((lVar12 != 0) && (local_68 != (long *)0x0)) {
    if (*local_68 == lVar12) {
      pplVar13 = &local_68;
      plVar15 = local_68;
    }
    else {
      do {
        plVar15 = local_68;
        local_68 = (long *)plVar15[3];
        if (local_68 == (long *)0x0) goto LAB_010edd4c;
      } while (*local_68 != lVar12);
      pplVar13 = (long **)(plVar15 + 3);
      plVar15 = local_68;
    }
    *pplVar13 = (long *)plVar15[3];
    plVar15[3] = (long)local_210;
    uStack_208 = CONCAT44(uStack_208._4_4_,(int)uStack_208 + 1);
    local_210 = plVar15;
  }
LAB_010edd4c:
  uVar3 = renameEditSql(param_1,&local_210,lVar5,lVar7,1);
  if (uVar3 != 0) {
LAB_010edd68:
    local_1d8 = uVar3;
LAB_010edd6c:
    if (local_1e8 == 0) {
      *(uint *)((long)param_1 + 0x24) = local_1d8;
      if ((*(ushort *)(*param_1 + 8) & 1) != 0) {
        if (local_1d8 == 0x204) {
          pcVar9 = "abort due to ROLLBACK";
        }
        else if (local_1d8 == 0x65) {
          pcVar9 = "no more rows available";
        }
        else if (local_1d8 == 100) {
          pcVar9 = "another row available";
        }
        else {
          local_1d8 = local_1d8 & 0xff;
          if ((local_1d8 < 0x1d) && ((1L << ((ulong)local_1d8 & 0x3f) & 0x1410004U) == 0)) {
            pcVar9 = (&sqlite3ErrStr_aMsg)[local_1d8];
          }
          else {
            pcVar9 = "unknown error";
          }
        }
        sqlite3VdbeMemSetStr(*param_1,pcVar9,0xffffffffffffffff,1,0);
      }
    }
    else {
      renameColumnParseError(param_1,"",param_3[1],param_3[2],auStack_1f0);
    }
  }
  renameParseCleanup(auStack_1f0);
  plVar15 = local_210;
joined_r0x010ede24:
  if (plVar15 == (long *)0x0) {
    *(undefined8 *)(lVar19 + 0x1f0) = uVar23;
    return;
  }
  plVar20 = (long *)plVar15[3];
  if (lVar19 != 0) {
    if (*(long *)(lVar19 + 0x2f8) != 0) {
      measureAllocationSize(lVar19,plVar15);
      plVar15 = plVar20;
      goto joined_r0x010ede24;
    }
    if (*(long **)(lVar19 + 0x1e8) <= plVar15) goto LAB_010ede88;
    if (*(long **)(lVar19 + 0x1d8) <= plVar15) {
      lVar5 = *(long *)(lVar19 + 0x1d0);
      *(long **)(lVar19 + 0x1d0) = plVar15;
      *plVar15 = lVar5;
      plVar15 = plVar20;
      goto joined_r0x010ede24;
    }
    if (*(long **)(lVar19 + 0x1e0) <= plVar15) {
      lVar5 = *(long *)(lVar19 + 0x1c0);
      *(long **)(lVar19 + 0x1c0) = plVar15;
      *plVar15 = lVar5;
      plVar15 = plVar20;
      goto joined_r0x010ede24;
    }
  }
LAB_010ede88:
  if (sqlite3Config != 0) {
    iVar4 = (*DAT_01118580)(plVar15);
    sqlite3Stat = sqlite3Stat - iVar4;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar15);
  plVar15 = plVar20;
  goto joined_r0x010ede24;
}

