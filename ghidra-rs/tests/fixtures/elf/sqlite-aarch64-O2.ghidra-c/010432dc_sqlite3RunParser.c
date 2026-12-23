
undefined8 sqlite3RunParser(long *param_1,char *param_2,long *param_3)

{
  long lVar1;
  ushort *puVar2;
  uint uVar3;
  ushort uVar4;
  char cVar5;
  ushort *puVar6;
  long *plVar7;
  long *plVar8;
  ushort uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  long lVar13;
  undefined8 *puVar14;
  char *pcVar15;
  undefined8 uVar16;
  uint uVar17;
  undefined8 uVar18;
  uint uVar19;
  long lVar20;
  ushort *local_a08;
  long *local_a00;
  undefined4 local_9f8 [594];
  ushort auStack_b0 [12];
  ushort *local_98;
  uint local_8c;
  char *local_88;
  long lStack_80;
  char *local_78;
  long lStack_70;
  
  lVar20 = *param_1;
  iVar12 = *(int *)(lVar20 + 0x8c);
  if (*(int *)(lVar20 + 0xd0) == 0) {
    *(undefined4 *)(lVar20 + 400) = 0;
  }
  *(undefined4 *)(param_1 + 3) = 0;
  uVar19 = 0xffffffff;
  local_98 = auStack_b0;
  param_1[0x26] = (long)param_2;
  uVar16 = *(undefined8 *)(lVar20 + 0x158);
  local_9f8[0] = 0;
  *(long **)(lVar20 + 0x158) = param_1;
  local_a08 = (ushort *)local_9f8;
  local_a00 = param_1;
LAB_0104335c:
  iVar10 = sqlite3GetToken(param_2,&local_8c);
  iVar12 = iVar12 - iVar10;
  if (-1 < iVar12) {
LAB_01043374:
    if (0xa2 < (int)local_8c) {
      if (*(int *)(lVar20 + 400) != 0) {
        *(undefined4 *)(param_1 + 3) = 9;
        goto LAB_01043848;
      }
      if (local_8c == 0xb6) goto code_r0x01043390;
      if (*param_2 == '\0') {
        if (uVar19 == 1) {
          local_8c = 0;
          iVar10 = 0;
        }
        else {
          if (uVar19 == 0) goto LAB_01043848;
          iVar10 = 0;
          local_8c = 1;
        }
      }
      else if (local_8c == 0xa5) {
        if (uVar19 != 0x17) goto LAB_01043540;
        pcVar15 = param_2 + 6;
        do {
          iVar11 = sqlite3GetToken(pcVar15,&local_78);
          pcVar15 = pcVar15 + iVar11;
        } while ((uint)local_78 == 0xb6);
        if (((((uint)local_78 - 0x74 < 0x31) &&
             ((1L << ((ulong)((uint)local_78 - 0x74) & 0x3f) & 0x1800000000003U) != 0)) ||
            ((uint)local_78 == 0x3b)) ||
           ((*(short *)(yyFallback + (long)(int)(uint)local_78 * 2) == 0x3b ||
            ((uint)local_78 != 0x16)))) goto LAB_01043540;
        local_8c = 0xa5;
      }
      else if (local_8c == 0xa4) {
        if (uVar19 != 0x17) goto LAB_01043540;
        pcVar15 = param_2 + 4;
        do {
          iVar11 = sqlite3GetToken(pcVar15,&local_78);
          pcVar15 = pcVar15 + iVar11;
        } while ((uint)local_78 == 0xb6);
        if ((((uint)local_78 - 0x74 < 0x31) &&
            ((1L << ((ulong)((uint)local_78 - 0x74) & 0x3f) & 0x1800000000003U) != 0)) ||
           ((uint)local_78 == 0x3b)) {
          local_8c = 0xa4;
        }
        else {
          uVar19 = (uint)*(ushort *)(yyFallback + (long)(int)(uint)local_78 * 2);
          if (*(ushort *)(yyFallback + (long)(int)(uint)local_78 * 2) != 0x3b) {
            uVar19 = (uint)local_78;
          }
          local_8c = 0xa4;
          if (uVar19 != 0x16 && uVar19 != 0x3b) {
            local_8c = 0x3b;
          }
        }
      }
      else {
        if (local_8c != 0xa3) {
          sqlite3ErrorMsg(param_1,"unrecognized token: \"%.*s\"",iVar10,param_2);
          goto LAB_01043848;
        }
        pcVar15 = param_2 + 6;
        do {
          iVar11 = sqlite3GetToken(pcVar15,&local_78);
          pcVar15 = pcVar15 + iVar11;
        } while ((uint)local_78 == 0xb6);
        if (((((uint)local_78 - 0x74 < 0x31) &&
             ((1L << ((ulong)((uint)local_78 - 0x74) & 0x3f) & 0x1800000000003U) != 0)) ||
            ((uint)local_78 == 0x3b)) ||
           ((*(short *)(yyFallback + (long)(int)(uint)local_78 * 2) == 0x3b ||
            ((uint)local_78 == 0x3b)))) {
          do {
            iVar11 = sqlite3GetToken(pcVar15,&local_78);
            pcVar15 = pcVar15 + iVar11;
          } while ((uint)local_78 == 0xb6);
          if (((0x30 < (uint)local_78 - 0x74) ||
              ((1L << ((ulong)((uint)local_78 - 0x74) & 0x3f) & 0x1800000000003U) == 0)) &&
             (((uint)local_78 != 0x3b &&
              (*(short *)(yyFallback + (long)(int)(uint)local_78 * 2) != 0x3b)))) {
            local_8c = 0xa3;
            if ((uint)local_78 != 0x18) {
              local_8c = 0x3b;
            }
            goto LAB_01043554;
          }
        }
LAB_01043540:
        local_8c = 0x3b;
      }
    }
LAB_01043554:
    uVar19 = local_8c;
    plVar7 = local_a00;
    param_1[0x1f] = (long)param_2;
    *(int *)(param_1 + 0x20) = iVar10;
    lVar13 = param_1[0x20];
    uVar9 = *local_a08;
    do {
      plVar8 = local_a00;
      if (uVar9 < 0x23c) {
        uVar3 = uVar19;
        do {
          uVar17 = uVar3;
          uVar3 = (uVar17 & 0xffff) + (uint)*(ushort *)(yy_shift_ofst + (ulong)uVar9 * 2);
          if ((uint)*(ushort *)(yy_lookahead + (ulong)uVar3 * 2) == (uVar17 & 0xffff)) {
            uVar9 = *(ushort *)(yy_action + (ulong)uVar3 * 2);
            goto LAB_01043608;
          }
          uVar3 = (uint)*(ushort *)(yyFallback + ((ulong)uVar17 & 0xffff) * 2);
        } while (*(ushort *)(yyFallback + ((ulong)uVar17 & 0xffff) * 2) != 0);
        if (((uVar17 & 0xffff) == 0) ||
           (lVar1 = (ulong)*(ushort *)(yy_shift_ofst + (ulong)uVar9 * 2) + 0x65,
           *(short *)(yy_lookahead + lVar1 * 2) != 0x65)) {
          uVar9 = *(ushort *)(yy_default + (ulong)uVar9 * 2);
        }
        else {
          uVar9 = *(ushort *)(yy_action + lVar1 * 2);
        }
      }
LAB_01043608:
      uVar3 = (uint)uVar9;
      if (uVar3 < 0x4d1) {
        if (uVar3 < 0x4ce) {
          puVar6 = local_a08;
          if (local_98 < local_a08 + 0xc) {
            while (local_a08 = puVar6, local_9f8 < puVar6) {
              local_a08 = puVar6 + -0xc;
              yy_destructor(&local_a08,puVar6[1],puVar6 + 4);
              puVar6 = local_a08;
            }
            goto LAB_010436bc;
          }
          *(char **)(local_a08 + 0x10) = param_2;
          *(long *)(local_a08 + 0x14) = lVar13;
          local_a08[0xd] = (ushort)uVar19;
          uVar4 = uVar9 + 0x194;
          if (uVar9 < 0x23c) {
            uVar4 = uVar9;
          }
          local_a08[0xc] = uVar4;
          local_a08 = local_a08 + 0xc;
          local_a00 = plVar8;
        }
        else if (uVar9 == 0x4cf) {
          local_a08 = local_a08 + -0xc;
          local_a00 = plVar8;
        }
        else {
          local_88 = param_2;
          lStack_80 = lVar13;
          local_78 = param_2;
          lStack_70 = lVar13;
          if (*param_2 == '\0') {
            sqlite3ErrorMsg(local_a00,"incomplete input");
          }
          else {
            sqlite3ErrorMsg(local_a00,"near \"%T\": syntax error",&local_78);
          }
          local_a00 = plVar8;
          yy_destructor(&local_a08,uVar19,&local_88);
        }
        goto LAB_01043770;
      }
      if ((yyRuleInfoNRhs[uVar3 - 0x4d1] == '\0') && (puVar6 = local_a08, local_98 <= local_a08))
      goto joined_r0x0104363c;
      uVar9 = yy_reduce(&local_a08,(ulong)(uVar3 - 0x4d1),param_2,lVar13,plVar7);
    } while( true );
  }
LAB_010437fc:
  *(undefined4 *)(param_1 + 3) = 0x12;
LAB_01043848:
  while (local_9f8 < local_a08) {
    puVar2 = local_a08 + 4;
    puVar6 = local_a08 + 1;
    local_a08 = local_a08 + -0xc;
    yy_destructor(&local_a08,*puVar6,puVar2);
  }
  if (*(char *)(lVar20 + 99) == '\0') {
    uVar19 = *(uint *)(param_1 + 3);
    if ((uVar19 != 0) && (uVar19 != 0x65)) goto LAB_01043868;
LAB_010438a0:
    lVar13 = param_1[1];
    if (lVar13 == 0) goto LAB_01043924;
LAB_010438a8:
    *param_3 = lVar13;
    sqlite3_log((int)param_1[3],"%s in \"%s\"",lVar13,param_1[0x26]);
    uVar18 = 1;
    param_1[1] = 0;
  }
  else {
    uVar19 = 7;
    *(undefined4 *)(param_1 + 3) = 7;
LAB_01043868:
    if (param_1[1] != 0) goto LAB_010438a0;
    if (uVar19 == 0x204) {
      pcVar15 = "abort due to ROLLBACK";
    }
    else if (uVar19 == 100) {
      pcVar15 = "another row available";
    }
    else {
      uVar19 = uVar19 & 0xff;
      if ((uVar19 < 0x1d) && ((1L << ((ulong)uVar19 & 0x3f) & 0x1410004U) == 0)) {
        pcVar15 = (&sqlite3ErrStr_aMsg)[uVar19];
      }
      else {
        pcVar15 = "unknown error";
      }
    }
    lVar13 = sqlite3MPrintf(lVar20,"%s",pcVar15);
    param_1[1] = lVar13;
    lVar13 = param_1[1];
    if (lVar13 != 0) goto LAB_010438a8;
LAB_01043924:
    uVar18 = 0;
  }
  param_1[0x26] = (long)param_2;
  if (((param_1[2] == 0) || ((int)param_1[6] < 1)) || (*(char *)((long)param_1 + 0x1e) != '\0')) {
    cVar5 = *(char *)((long)param_1 + 0x1e);
  }
  else {
    sqlite3VdbeDelete();
    param_1[2] = 0;
    cVar5 = *(char *)((long)param_1 + 0x1e);
  }
  if (cVar5 == '\0') {
    puVar14 = (undefined8 *)param_1[0x12];
    if (puVar14 != (undefined8 *)0x0) {
      if (*(long *)(lVar20 + 0x2f8) == 0) {
        if (puVar14 < *(undefined8 **)(lVar20 + 0x1e8)) {
          if (puVar14 < *(undefined8 **)(lVar20 + 0x1d8)) {
            if (puVar14 < *(undefined8 **)(lVar20 + 0x1e0)) goto LAB_010439a4;
            *puVar14 = *(undefined8 *)(lVar20 + 0x1c0);
            *(undefined8 **)(lVar20 + 0x1c0) = puVar14;
          }
          else {
            *puVar14 = *(undefined8 *)(lVar20 + 0x1d0);
            *(undefined8 **)(lVar20 + 0x1d0) = puVar14;
          }
        }
        else {
LAB_010439a4:
          if (sqlite3Config != 0) {
            iVar12 = (*DAT_01118580)(puVar14);
            sqlite3Stat = sqlite3Stat - iVar12;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar14);
        }
      }
      else {
        measureAllocationSize(lVar20);
      }
    }
    param_1[0x12] = 0;
    *(undefined4 *)(param_1 + 0x11) = 0;
  }
  lVar13 = param_1[0x2d];
  if (lVar13 != 0) {
    if (sqlite3Config != 0) {
      iVar12 = (*DAT_01118580)(lVar13);
      sqlite3Stat = sqlite3Stat - iVar12;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar13);
  }
  if (*(byte *)((long)param_1 + 0x10c) == 0) {
    lVar13 = param_1[0x27];
    if (((lVar13 != 0) &&
        ((*(long *)(lVar20 + 0x2f8) != 0 ||
         (iVar12 = *(int *)(lVar13 + 0x2c) + -1, *(int *)(lVar13 + 0x2c) = iVar12, iVar12 == 0))))
       && (deleteTable(lVar20), 1 < *(byte *)((long)param_1 + 0x10c))) goto LAB_01043a94;
LAB_01043ad8:
    sqlite3DeleteTrigger(lVar20,param_1[0x29]);
    puVar14 = (undefined8 *)param_1[0x24];
  }
  else {
    if (*(byte *)((long)param_1 + 0x10c) < 2) goto LAB_01043ad8;
LAB_01043a94:
    puVar14 = (undefined8 *)param_1[0x24];
  }
  if (puVar14 != (undefined8 *)0x0) {
    if (*(long *)(lVar20 + 0x2f8) == 0) {
      if (puVar14 < *(undefined8 **)(lVar20 + 0x1e8)) {
        if (*(undefined8 **)(lVar20 + 0x1d8) <= puVar14) {
          *puVar14 = *(undefined8 *)(lVar20 + 0x1d0);
          *(undefined8 **)(lVar20 + 0x1d0) = puVar14;
          goto LAB_01043b98;
        }
        if (*(undefined8 **)(lVar20 + 0x1e0) <= puVar14) {
          *puVar14 = *(undefined8 *)(lVar20 + 0x1c0);
          *(undefined8 **)(lVar20 + 0x1c0) = puVar14;
          goto LAB_01043b98;
        }
      }
      if (sqlite3Config != 0) {
        iVar12 = (*DAT_01118580)(puVar14);
        sqlite3Stat = sqlite3Stat - iVar12;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar14);
    }
    else {
      measureAllocationSize(lVar20);
    }
  }
LAB_01043b98:
  *(undefined8 *)(lVar20 + 0x158) = uVar16;
  return uVar18;
code_r0x01043390:
  param_2 = param_2 + iVar10;
  iVar10 = sqlite3GetToken(param_2,&local_8c);
  iVar12 = iVar12 - iVar10;
  if (iVar12 < 0) goto LAB_010437fc;
  goto LAB_01043374;
joined_r0x0104363c:
  while (local_a08 = puVar6, local_9f8 < puVar6) {
    local_a08 = puVar6 + -0xc;
    yy_destructor(&local_a08,puVar6[1],puVar6 + 4);
    puVar6 = local_a08;
  }
LAB_010436bc:
  sqlite3ErrorMsg(plVar8,"parser stack overflow");
  local_a00 = plVar8;
LAB_01043770:
  param_2 = param_2 + iVar10;
  if ((int)param_1[3] != 0) goto LAB_01043848;
  goto LAB_0104335c;
}

