
undefined8 sqlite3RunParser_constprop_0(long *param_1,char *param_2,long *param_3)

{
  int *piVar1;
  byte bVar2;
  ushort uVar3;
  long lVar4;
  undefined8 uVar5;
  ushort *puVar6;
  long *plVar7;
  long *plVar8;
  ushort uVar9;
  int iVar10;
  int iVar11;
  long lVar12;
  ulong uVar13;
  uint uVar14;
  char *pcVar15;
  undefined8 uVar16;
  long lVar17;
  ulong uVar18;
  ulong uVar19;
  long in_FS_OFFSET;
  char *local_a30;
  uint local_a1c;
  uint local_a18;
  int local_a14;
  uint local_9dc;
  char *local_9d8;
  long local_9d0;
  char *local_9c8;
  long local_9c0;
  ushort *local_9b8;
  long *plStack_9b0;
  undefined4 local_9a8 [594];
  ushort local_60 [12];
  ushort *local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = *param_1;
  local_a14 = *(int *)(lVar4 + 0x8c);
  if (*(int *)(lVar4 + 0xd0) == 0) {
    *(undefined4 *)(lVar4 + 400) = 0;
  }
  local_48 = local_60;
  local_9a8[0] = 0;
  *(undefined4 *)(param_1 + 3) = 0;
  uVar5 = *(undefined8 *)(lVar4 + 0x158);
  param_1[0x26] = (long)param_2;
  *(long **)(lVar4 + 0x158) = param_1;
  local_a1c = 0xffffffff;
  local_9b8 = (ushort *)local_9a8;
  plStack_9b0 = param_1;
LAB_004a3c80:
  iVar10 = sqlite3GetToken(param_2,&local_9dc);
  local_a14 = local_a14 - iVar10;
  local_a30 = param_2;
  puVar6 = local_9b8;
  if (-1 < local_a14) {
    if ((int)local_9dc < 0xa3) {
      uVar19 = (ulong)local_9dc;
      local_a30 = param_2 + iVar10;
      local_a18 = local_9dc & 0xffff;
      goto LAB_004a3cd0;
    }
    if (*(int *)(lVar4 + 400) != 0) {
      *(undefined4 *)(param_1 + 3) = 9;
      goto joined_r0x004a415e;
    }
    if (local_9dc == 0xb6) {
      local_a30 = param_2 + iVar10;
      goto LAB_004a3e61;
    }
    if (*param_2 == '\0') {
      iVar10 = 0;
      if (local_a1c != 1) {
        if (local_a1c != 0) {
          local_9dc = 1;
          uVar19 = 1;
          local_a18 = 1;
          goto LAB_004a3cd0;
        }
        goto joined_r0x004a415e;
      }
      local_9dc = 0;
      uVar19 = 0;
      local_a18 = 0;
    }
    else {
      if (local_9dc == 0xa3) {
        local_9c8 = param_2 + 6;
        iVar11 = getToken(&local_9c8);
        if ((iVar11 == 0x3b) && (iVar11 = getToken(&local_9c8), iVar11 == 0x18)) {
          local_a1c = 0xa3;
          uVar19 = 0xa3;
        }
        else {
LAB_004a4005:
          local_a1c = 0x3b;
          uVar19 = 0x3b;
        }
      }
      else if (local_9dc == 0xa4) {
        local_9c8 = param_2 + 4;
        if ((local_a1c != 0x17) ||
           ((iVar11 = getToken(&local_9c8), iVar11 != 0x16 && (iVar11 != 0x3b)))) goto LAB_004a4005;
        local_a1c = 0xa4;
        uVar19 = 0xa4;
      }
      else {
        if (local_9dc != 0xa5) {
          sqlite3ErrorMsg(param_1,"unrecognized token: \"%.*s\"",iVar10);
          puVar6 = local_9b8;
          goto joined_r0x004a415e;
        }
        local_9c8 = param_2 + 6;
        if ((local_a1c != 0x17) || (iVar11 = getToken(&local_9c8), iVar11 != 0x16))
        goto LAB_004a4005;
        local_a1c = 0xa5;
        uVar19 = 0xa5;
      }
      local_a30 = param_2 + iVar10;
      local_9dc = local_a1c;
      local_a18 = local_a1c;
    }
LAB_004a3cd0:
    plVar7 = plStack_9b0;
    local_a1c = local_9dc;
    *(int *)(param_1 + 0x20) = iVar10;
    lVar12 = param_1[0x20];
    param_1[0x1f] = (long)param_2;
    uVar9 = *local_9b8;
    do {
      plVar8 = plStack_9b0;
      if (uVar9 < 0x23c) {
        uVar14 = (uint)*(ushort *)(yy_shift_ofst + (ulong)uVar9 * 2);
        uVar13 = uVar19 & 0xffff;
        lVar17 = (long)(int)(uVar14 + (int)uVar13);
        uVar18 = uVar19;
        if ((ushort)uVar19 != *(ushort *)(yy_lookahead + lVar17 * 2)) {
          do {
            uVar3 = *(ushort *)(yyFallback + uVar13 * 2);
            if (uVar3 == 0) {
              if ((*(short *)(yy_lookahead + (long)(int)(uVar14 + 0x65) * 2) == 0x65) &&
                 ((short)uVar18 != 0)) {
                uVar9 = *(ushort *)(yy_action + (long)(int)(uVar14 + 0x65) * 2);
              }
              else {
                uVar9 = *(ushort *)(yy_default + (ulong)uVar9 * 2);
              }
              goto joined_r0x004a3dd4;
            }
            uVar13 = (ulong)(uint)uVar3;
            lVar17 = (long)(int)(uVar14 + uVar3);
            uVar18 = uVar13;
          } while (uVar3 != *(ushort *)(yy_lookahead + lVar17 * 2));
        }
        uVar9 = *(ushort *)(yy_action + lVar17 * 2);
      }
joined_r0x004a3dd4:
      if (uVar9 < 0x4d1) {
        if (uVar9 < 0x4ce) {
          puVar6 = local_9b8;
          if (local_48 < local_9b8 + 0xc) goto joined_r0x004a4099;
          local_9b8[0xd] = (ushort)uVar19;
          if (0x23b < uVar9) {
            uVar9 = uVar9 + 0x194;
          }
          *(char **)(local_9b8 + 0x10) = param_2;
          *(int *)(local_9b8 + 0x14) = iVar10;
          local_9b8[0xc] = uVar9;
          local_9b8 = local_9b8 + 0xc;
        }
        else if (uVar9 == 0x4cf) {
          local_9b8 = local_9b8 + -0xc;
        }
        else {
          local_9d8 = param_2;
          local_9d0 = lVar12;
          local_9c8 = param_2;
          local_9c0 = lVar12;
          if (*param_2 == '\0') {
            sqlite3ErrorMsg(plStack_9b0,"incomplete input");
          }
          else {
            sqlite3ErrorMsg(plStack_9b0,"near \"%T\": syntax error",&local_9c8);
          }
          plStack_9b0 = plVar8;
          yy_destructor_isra_0(plVar8,local_a18,&local_9d8);
        }
        iVar10 = (int)param_1[3];
        goto joined_r0x004a3e5b;
      }
      if ((yyRuleInfoNRhs[uVar9 - 0x4d1] == '\0') && (puVar6 = local_9b8, local_48 <= local_9b8))
      goto joined_r0x004a3e90;
      uVar9 = yy_reduce_isra_0(&local_9b8,(ulong)(uVar9 - 0x4d1),param_2,lVar12,plVar7);
    } while( true );
  }
  *(undefined4 *)(param_1 + 3) = 0x12;
joined_r0x004a415e:
  while (local_9a8 < puVar6) {
    local_9b8 = puVar6 + -0xc;
    yy_destructor_isra_0(plStack_9b0,puVar6[1],puVar6 + 4);
    puVar6 = local_9b8;
  }
  lVar12 = param_1[1];
  local_9b8 = puVar6;
  if (*(char *)(lVar4 + 99) == '\0') {
    uVar14 = *(uint *)(param_1 + 3);
    if ((uVar14 == 0) || (uVar14 == 0x65)) goto LAB_004a42f6;
    if (lVar12 == 0) {
      if (uVar14 == 0x204) {
        pcVar15 = "abort due to ROLLBACK";
      }
      else {
        if (uVar14 != 100) {
          uVar19 = (ulong)(byte)uVar14;
          if ((uVar14 & 0xff) < 0x1d) goto LAB_004a442f;
          goto LAB_004a44a7;
        }
        pcVar15 = "another row available";
      }
      goto LAB_004a443f;
    }
LAB_004a41be:
    *param_3 = lVar12;
    sqlite3_log(uVar14,"%s in \"%s\"",lVar12,param_1[0x26]);
    param_1[1] = 0;
    uVar16 = 1;
  }
  else {
    *(undefined4 *)(param_1 + 3) = 7;
    if (lVar12 != 0) {
      uVar14 = 7;
      goto LAB_004a41be;
    }
    uVar19 = 7;
LAB_004a442f:
    pcVar15 = (&aMsg_69)[uVar19];
    if (pcVar15 == (char *)0x0) {
LAB_004a44a7:
      pcVar15 = "unknown error";
    }
LAB_004a443f:
    lVar12 = sqlite3MPrintf(lVar4,&DAT_004b7643,pcVar15);
    param_1[1] = lVar12;
LAB_004a42f6:
    uVar16 = 0;
    if (lVar12 != 0) {
      uVar14 = *(uint *)(param_1 + 3);
      goto LAB_004a41be;
    }
  }
  param_1[0x26] = (long)local_a30;
  if ((param_1[2] == 0) || ((int)param_1[6] < 1)) {
LAB_004a42a0:
    if (*(char *)((long)param_1 + 0x1e) == '\0') {
      if (param_1[0x12] != 0) {
        sqlite3DbFreeNN(lVar4);
      }
      param_1[0x12] = 0;
      *(undefined4 *)(param_1 + 0x11) = 0;
    }
  }
  else if (*(char *)((long)param_1 + 0x1e) == '\0') {
    sqlite3VdbeDelete();
    param_1[2] = 0;
    goto LAB_004a42a0;
  }
  sqlite3_free(param_1[0x2d]);
  bVar2 = *(byte *)((long)param_1 + 0x10c);
  if (bVar2 == 0) {
    if (param_1[0x27] != 0) {
      if (*(long *)(lVar4 + 0x2f8) == 0) {
        piVar1 = (int *)(param_1[0x27] + 0x2c);
        *piVar1 = *piVar1 + -1;
        if (*piVar1 != 0) goto LAB_004a43ab;
      }
      deleteTable(lVar4);
      bVar2 = *(byte *)((long)param_1 + 0x10c);
      goto joined_r0x004a43a5;
    }
  }
  else {
joined_r0x004a43a5:
    if (1 < bVar2) goto LAB_004a423e;
  }
LAB_004a43ab:
  if ((param_1[0x29] != 0) && (*(char *)(param_1[0x29] + 0x12) == '\0')) {
    sqlite3DeleteTrigger_part_0(lVar4);
  }
LAB_004a423e:
  if (param_1[0x24] != 0) {
    sqlite3DbFreeNN(lVar4);
  }
  *(undefined8 *)(lVar4 + 0x158) = uVar5;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar16;
joined_r0x004a4099:
  while (local_9b8 = puVar6, local_9a8 < puVar6) {
    local_9b8 = puVar6 + -0xc;
    yy_destructor_isra_0(plStack_9b0,puVar6[1],puVar6 + 4);
    puVar6 = local_9b8;
  }
  goto LAB_004a3ece;
joined_r0x004a3e90:
  while (local_9b8 = puVar6, local_9a8 < puVar6) {
    local_9b8 = puVar6 + -0xc;
    yy_destructor_isra_0(plStack_9b0,puVar6[1],puVar6 + 4);
    puVar6 = local_9b8;
  }
LAB_004a3ece:
  sqlite3ErrorMsg(plVar8,"parser stack overflow");
  iVar10 = (int)param_1[3];
  plStack_9b0 = plVar8;
joined_r0x004a3e5b:
  puVar6 = local_9b8;
  if (iVar10 != 0) goto joined_r0x004a415e;
LAB_004a3e61:
  param_2 = local_a30;
  goto LAB_004a3c80;
}

