
void attachFunc(long *param_1,undefined8 param_2,long *param_3)

{
  bool bVar1;
  byte bVar2;
  char *pcVar3;
  c_char *s;
  uint uVar4;
  char cVar5;
  bool bVar6;
  int iVar7;
  uint uVar8;
  long lVar9;
  c_char *pcVar10;
  usize uVar11;
  ____u8 dest;
  long *plVar12;
  long *plVar13;
  ulong uVar14;
  long lVar15;
  ushort uVar16;
  undefined8 *puVar17;
  undefined8 *puVar18;
  byte bVar19;
  byte bVar20;
  byte *pbVar21;
  undefined1 uVar22;
  undefined1 uVar23;
  long *plVar24;
  char *pcVar25;
  long lVar26;
  long lVar27;
  long lVar28;
  long lVar29;
  long lVar30;
  long local_78;
  long *local_70;
  uint local_64;
  long local_60;
  long local_58;
  
  lVar9 = *param_3;
  local_60 = 0;
  local_58 = 0;
  plVar24 = *(long **)(*param_1 + 0x28);
  local_70 = (long *)0x0;
  if (lVar9 == 0) {
LAB_010e4ab4:
    pcVar25 = (char *)0x0;
    lVar9 = param_3[1];
    pcVar10 = (c_char *)0x0;
    if (lVar9 != 0) {
LAB_010e4ac0:
      if ((((*(ushort *)(lVar9 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
        pcVar10 = *(c_char **)(lVar9 + 0x10);
      }
      else if ((*(ushort *)(lVar9 + 8) & 1) == 0) {
        pcVar10 = (c_char *)valueToText(lVar9,1);
      }
      else {
        pcVar10 = (c_char *)0x0;
      }
    }
  }
  else if ((((*(ushort *)(lVar9 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01'))
  {
    pcVar25 = *(char **)(lVar9 + 0x10);
    lVar9 = param_3[1];
    if (lVar9 != 0) goto LAB_010e4ac0;
    pcVar10 = (c_char *)0x0;
  }
  else {
    if ((*(ushort *)(lVar9 + 8) & 1) != 0) goto LAB_010e4ab4;
    pcVar25 = (char *)valueToText(lVar9,1);
    lVar9 = param_3[1];
    if (lVar9 != 0) goto LAB_010e4ac0;
    pcVar10 = (c_char *)0x0;
  }
  pcVar3 = "";
  if (pcVar25 != (char *)0x0) {
    pcVar3 = pcVar25;
  }
  s = (c_char *)0x100607c;
  if (pcVar10 != (c_char *)0x0) {
    s = pcVar10;
  }
  if ((*(byte *)((long)plVar24 + 0xc6) >> 2 & 1) == 0) {
    uVar8 = *(uint *)(plVar24 + 5);
    if ((int)uVar8 < *(int *)((long)plVar24 + 0xa4) + 2) {
      plVar12 = (long *)plVar24[4];
      if (0 < (int)uVar8) {
        uVar14 = 0;
LAB_010e4b4c:
        lVar9 = 0;
        do {
          bVar20 = *(byte *)(plVar12[uVar14 * 4] + lVar9);
          if (bVar20 == s[lVar9]) {
            if (bVar20 == 0) goto LAB_010e4bd4;
          }
          else if (sqlite3UpperToLower[bVar20] != sqlite3UpperToLower[s[lVar9]]) goto LAB_010e4b88;
          lVar9 = lVar9 + 1;
        } while( true );
      }
LAB_010e4e38:
      if (plVar12 == plVar24 + 0x52) {
        plVar12 = (long *)sqlite3DbMallocRawNN(plVar24,0x60);
        if (plVar12 == (long *)0x0) {
          return;
        }
        plVar13 = (long *)plVar24[4];
        lVar26 = plVar13[4];
        lVar15 = plVar13[7];
        lVar9 = plVar13[6];
        lVar28 = plVar13[1];
        lVar27 = *plVar13;
        lVar30 = plVar13[3];
        lVar29 = plVar13[2];
        plVar12[5] = plVar13[5];
        plVar12[4] = lVar26;
        plVar12[7] = lVar15;
        plVar12[6] = lVar9;
        plVar12[1] = lVar28;
        *plVar12 = lVar27;
        plVar12[3] = lVar30;
        plVar12[2] = lVar29;
        goto LAB_010e512c;
      }
      uVar14 = (long)(int)uVar8 * 0x20 + 0x20;
      if (plVar12 == (long *)0x0) {
        plVar12 = (long *)sqlite3DbMallocRawNN(plVar24,uVar14);
LAB_010e5124:
        if (plVar12 == (long *)0x0) {
          return;
        }
      }
      else {
        if ((long *)plVar24[0x3d] <= plVar12) {
LAB_010e511c:
          plVar12 = (long *)dbReallocFinish(plVar24);
          goto LAB_010e5124;
        }
        if (plVar12 < (long *)plVar24[0x3b]) {
          if ((plVar12 < (long *)plVar24[0x3c]) || (*(ushort *)((long)plVar24 + 0x19e) < uVar14))
          goto LAB_010e511c;
        }
        else if (0x80 < uVar14) goto LAB_010e511c;
      }
LAB_010e512c:
      plVar24[4] = (long)plVar12;
      plVar12 = plVar12 + (long)(int)plVar24[5] * 4;
      plVar12[1] = 0;
      *plVar12 = 0;
      plVar12[3] = 0;
      plVar12[2] = 0;
      local_64 = *(uint *)((long)plVar24 + 0x4c);
      iVar7 = sqlite3ParseUri(*(undefined8 *)(*plVar24 + 0x18),pcVar3,&local_64,&local_78,&local_58,
                              &local_60);
      lVar9 = local_60;
      if (iVar7 != 0) {
        if (((iVar7 == 7) && (*(char *)((long)plVar24 + 99) == '\0')) &&
           (*(char *)((long)plVar24 + 100) == '\0')) {
          *(undefined1 *)((long)plVar24 + 99) = 1;
          if (0 < *(int *)((long)plVar24 + 0xdc)) {
            *(undefined4 *)(plVar24 + 0x32) = 1;
          }
          *(undefined2 *)((long)plVar24 + 0x19c) = 0;
          *(int *)(plVar24 + 0x33) = (int)plVar24[0x33] + 1;
          if (plVar24[0x2b] != 0) {
            *(undefined4 *)(plVar24[0x2b] + 0x18) = 7;
          }
        }
        *(undefined4 *)((long)param_1 + 0x24) = 1;
        sqlite3VdbeMemSetStr(*param_1,local_60,0xffffffffffffffff,1,0xffffffffffffffff);
        if (lVar9 == 0) {
          return;
        }
        if (sqlite3Config != 0) {
          iVar7 = (*DAT_01118580)(lVar9);
          sqlite3Stat = sqlite3Stat - iVar7;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
                    /* WARNING: Could not recover jumptable at 0x010e5244. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_01118570)(lVar9);
        return;
      }
      local_64 = local_64 | 0x100;
      uVar8 = sqlite3BtreeOpen(local_78,local_58,plVar24,plVar12 + 1,0);
      *(int *)(plVar24 + 5) = (int)plVar24[5] + 1;
      uVar11 = strlen(s);
      dest = (____u8)sqlite3DbMallocRawNN(plVar24,uVar11 + 1);
      if (dest != (____u8)0x0) {
        memcpyFast(dest,s,uVar11 + 1);
      }
      *plVar12 = (long)dest;
      *(undefined1 *)((long)plVar24 + 0x6b) = 0;
      goto joined_r0x010e4cd4;
    }
    local_70 = (long *)sqlite3MPrintf(plVar24,"too many attached databases - max %d");
LAB_010e4c34:
    uVar8 = 0;
joined_r0x010e4f74:
    if (local_70 == (long *)0x0) goto LAB_010e4fec;
  }
  else {
    iVar7 = sqlite3_initialize();
    lVar9 = vfsList;
    if (iVar7 != 0) {
      return;
    }
    while( true ) {
      if (lVar9 == 0) {
        return;
      }
      iVar7 = strcmp("memdb",*(char **)(lVar9 + 0x18));
      if (iVar7 == 0) break;
      lVar9 = *(long *)(lVar9 + 0x10);
    }
    plVar12 = (long *)(plVar24[4] + (ulong)*(byte *)((long)plVar24 + 0xc4) * 0x20);
    local_78 = lVar9;
    if (plVar12[1] != 0) {
      sqlite3BtreeClose();
    }
    plVar12[1] = 0;
    plVar12[3] = 0;
    uVar8 = sqlite3BtreeOpen(lVar9,&DAT_0100bce6,plVar24,plVar12 + 1,0,0x100);
    *(undefined1 *)((long)plVar24 + 0x6b) = 0;
joined_r0x010e4cd4:
    if (uVar8 == 0) {
      lVar9 = sqlite3SchemaGet(plVar24,plVar12[1]);
      plVar12[3] = lVar9;
      if (lVar9 == 0) {
        bVar1 = false;
        uVar8 = 7;
      }
      else if ((*(char *)(lVar9 + 0x70) == '\0') || (*(char *)(lVar9 + 0x71) == (char)plVar24[0xc]))
      {
        uVar8 = 0;
        bVar1 = true;
      }
      else {
        local_70 = (long *)sqlite3MPrintf(plVar24,
                                          "attached databases must use the same text encoding as main database"
                                         );
        bVar1 = false;
        uVar8 = 1;
      }
      lVar9 = *(long *)plVar12[1];
      plVar13 = (long *)((long *)plVar12[1])[1];
      lVar15 = *plVar13;
      cVar5 = *(char *)(lVar15 + 0x10);
      if (cVar5 == '\0') {
        if ((*(long *)(lVar15 + 0x120) == 0) ||
           (*(char *)(*(long *)(lVar15 + 0x120) + 0x3f) != '\x02')) {
          *(undefined1 *)(lVar15 + 8) = *(undefined1 *)((long)plVar24 + 0x65);
        }
      }
      puVar18 = *(undefined8 **)(plVar24[4] + 8);
      uVar16 = 0;
      if (puVar18 != (undefined8 *)0x0) {
        lVar26 = puVar18[1];
        *(undefined8 *)(lVar26 + 8) = *puVar18;
        uVar16 = *(ushort *)(lVar26 + 0x28) & 0xc;
      }
      plVar13[1] = lVar9;
      uVar4 = *(uint *)(plVar24 + 6);
      *(ushort *)(plVar13 + 5) = *(ushort *)(plVar13 + 5) & 0xfff3 | uVar16;
      if (cVar5 == '\0') {
        bVar6 = (uVar4 & 8) != 0;
        uVar22 = 0;
        bVar20 = 8;
        if (bVar6) {
          bVar20 = 0xc;
        }
        bVar19 = 2;
        if (bVar6) {
          bVar19 = 3;
        }
        uVar23 = 1;
      }
      else {
        uVar23 = 0;
        bVar19 = 0;
        bVar20 = 0;
        uVar22 = 1;
      }
      *(undefined1 *)(lVar15 + 0xb) = uVar22;
      *(undefined1 *)(lVar15 + 0xc) = uVar23;
      if ((uVar4 & 0x10) != 0 && cVar5 == '\0') {
        bVar20 = 0xc;
      }
      bVar2 = *(byte *)(lVar15 + 0x19) & 0xfe;
      if ((uVar4 & 0x20) == 0) {
        bVar2 = bVar2 + 1;
      }
      *(undefined1 *)(lVar15 + 0xd) = 0;
      *(byte *)(lVar15 + 0xe) = bVar19;
      *(byte *)(lVar15 + 0xf) = bVar20 | bVar19;
      *(byte *)(lVar15 + 0x19) = bVar2;
      *(undefined1 *)(plVar12 + 2) = 3;
      if ((bVar1) && (uVar8 = 7, *plVar12 != 0)) {
        uVar8 = 0;
      }
    }
    else {
      if (uVar8 == 0x13) {
        local_70 = (long *)sqlite3MPrintf(plVar24,"database is already attached");
        uVar8 = 1;
      }
      *(undefined1 *)(plVar12 + 2) = 3;
    }
    if (local_58 != 0) {
      for (pcVar25 = (char *)(local_58 + -4);
          (((pcVar25[3] != '\0' || (pcVar25[2] != '\0')) || (pcVar25[1] != '\0')) ||
          (*pcVar25 != '\0')); pcVar25 = pcVar25 + -1) {
      }
      if (sqlite3Config != 0) {
        iVar7 = (*DAT_01118580)(pcVar25);
        sqlite3Stat = sqlite3Stat - iVar7;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(pcVar25);
    }
    if (uVar8 == 0) {
      uVar8 = *(uint *)(plVar24 + 5);
      uVar14 = (ulong)uVar8;
      if (0 < (int)uVar8) {
        puVar18 = (undefined8 *)(plVar24[4] + 8);
        do {
          puVar17 = (undefined8 *)*puVar18;
          if (puVar17 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar17[1] + 8) = *puVar17;
          }
          uVar14 = uVar14 - 1;
          puVar18 = puVar18 + 4;
        } while (uVar14 != 0);
      }
      uVar4 = *(uint *)((long)plVar24 + 0x2c);
      *(undefined1 *)((long)plVar24 + 0xc4) = 0;
      *(uint *)((long)plVar24 + 0x2c) = uVar4 & 0xffffffef;
      if ((*(byte *)((long)plVar24 + 0xc6) >> 2 & 1) != 0) {
        return;
      }
      lVar9 = *(long *)(plVar24[4] + 0x18);
      *(undefined1 *)(plVar24 + 0xc) = *(undefined1 *)(lVar9 + 0x71);
      if ((*(byte *)(lVar9 + 0x72) & 1) != 0) {
LAB_010e4f0c:
        if (1 < (int)uVar8) {
          lVar9 = (ulong)uVar8 * 0x20 + -8;
          uVar14 = (ulong)uVar8;
          do {
            if (((*(ushort *)(*(long *)(plVar24[4] + lVar9) + 0x72) & 1) == 0) &&
               (uVar8 = sqlite3InitOne(plVar24,(int)uVar14 + -1,&local_70,0), uVar8 != 0))
            goto LAB_010e4f64;
            lVar9 = lVar9 + -0x20;
            bVar1 = 2 < uVar14;
            uVar14 = uVar14 - 1;
          } while (bVar1);
        }
        if ((uVar4 & 1) == 0) {
          *(uint *)((long)plVar24 + 0x2c) = *(uint *)((long)plVar24 + 0x2c) & 0xfffffffe;
          return;
        }
        return;
      }
      uVar8 = sqlite3InitOne(plVar24,0,&local_70,0);
      if (uVar8 == 0) {
        uVar8 = *(uint *)(plVar24 + 5);
        goto LAB_010e4f0c;
      }
LAB_010e4f64:
      bVar20 = *(byte *)((long)plVar24 + 0xc6);
    }
    else {
      bVar20 = *(byte *)((long)plVar24 + 0xc6);
    }
    if ((bVar20 >> 2 & 1) != 0) goto joined_r0x010e4f74;
    lVar9 = (long)(int)plVar24[5] + -1;
    if (*(long *)(plVar24[4] + lVar9 * 0x20 + 8) != 0) {
      sqlite3BtreeClose();
      lVar15 = plVar24[4] + lVar9 * 0x20;
      *(undefined8 *)(lVar15 + 8) = 0;
      *(undefined8 *)(lVar15 + 0x18) = 0;
    }
    sqlite3ResetAllSchemasOfConnection(plVar24);
    plVar12 = local_70;
    *(int *)(plVar24 + 5) = (int)lVar9;
    if ((uVar8 == 0xc0a) || (uVar8 == 7)) {
      if ((*(char *)((long)plVar24 + 99) == '\0') && (*(char *)((long)plVar24 + 100) == '\0')) {
        *(undefined1 *)((long)plVar24 + 99) = 1;
        if (0 < *(int *)((long)plVar24 + 0xdc)) {
          *(undefined4 *)(plVar24 + 0x32) = 1;
        }
        *(undefined2 *)((long)plVar24 + 0x19c) = 0;
        *(int *)(plVar24 + 0x33) = (int)plVar24[0x33] + 1;
        if (plVar24[0x2b] != 0) {
          *(undefined4 *)(plVar24[0x2b] + 0x18) = 7;
        }
      }
      if (local_70 != (long *)0x0) {
        if (plVar24[0x5f] == 0) {
          if (local_70 < (long *)plVar24[0x3d]) {
            if (local_70 < (long *)plVar24[0x3b]) {
              if (local_70 < (long *)plVar24[0x3c]) goto LAB_010e5434;
              lVar9 = plVar24[0x38];
              plVar24[0x38] = (long)local_70;
            }
            else {
              lVar9 = plVar24[0x3a];
              plVar24[0x3a] = (long)local_70;
            }
            *local_70 = lVar9;
          }
          else {
LAB_010e5434:
            if (sqlite3Config != 0) {
              iVar7 = (*DAT_01118580)(local_70);
              sqlite3Stat = sqlite3Stat - iVar7;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(plVar12);
          }
        }
        else {
          measureAllocationSize(plVar24);
        }
      }
      local_70 = (long *)sqlite3MPrintf(plVar24,"out of memory");
      goto joined_r0x010e4f74;
    }
    if (local_70 == (long *)0x0) {
      local_70 = (long *)sqlite3MPrintf(plVar24,"unable to open database: %s",pcVar3);
      goto joined_r0x010e4f74;
    }
  }
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,local_70,0xffffffffffffffff,1,0xffffffffffffffff);
  plVar12 = local_70;
  if (local_70 == (long *)0x0) goto LAB_010e4fec;
  if (plVar24 != (long *)0x0) {
    if (plVar24[0x5f] != 0) {
      measureAllocationSize(plVar24,local_70);
      goto LAB_010e4fec;
    }
    if (local_70 < (long *)plVar24[0x3d]) {
      if ((long *)plVar24[0x3b] <= local_70) {
        lVar9 = plVar24[0x3a];
        plVar24[0x3a] = (long)local_70;
        *local_70 = lVar9;
        goto LAB_010e4fec;
      }
      if ((long *)plVar24[0x3c] <= local_70) {
        lVar9 = plVar24[0x38];
        plVar24[0x38] = (long)local_70;
        *local_70 = lVar9;
        goto LAB_010e4fec;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar7 = (*DAT_01118580)(local_70);
    sqlite3Stat = sqlite3Stat - iVar7;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar12);
LAB_010e4fec:
  if (uVar8 != 0) {
    *(uint *)((long)param_1 + 0x24) = uVar8;
    if ((*(ushort *)(*param_1 + 8) & 1) != 0) {
      if (uVar8 == 0x204) {
        pcVar25 = "abort due to ROLLBACK";
      }
      else if (uVar8 == 0x65) {
        pcVar25 = "no more rows available";
      }
      else if (uVar8 == 100) {
        pcVar25 = "another row available";
      }
      else {
        uVar8 = uVar8 & 0xff;
        if ((uVar8 < 0x1d) && ((1L << ((ulong)uVar8 & 0x3f) & 0x1410004U) == 0)) {
          pcVar25 = (&sqlite3ErrStr_aMsg)[uVar8];
        }
        else {
          pcVar25 = "unknown error";
        }
      }
      sqlite3VdbeMemSetStr(*param_1,pcVar25,0xffffffffffffffff,1,0);
    }
  }
  return;
LAB_010e4b88:
  if (uVar14 == 0) {
    pbVar21 = &DAT_01002ed9;
    pcVar10 = s;
    do {
      bVar20 = *pbVar21;
      if (bVar20 == *pcVar10) {
        if (bVar20 == 0) goto LAB_010e4bd4;
      }
      else if (sqlite3UpperToLower[bVar20] != sqlite3UpperToLower[*pcVar10]) break;
      pbVar21 = pbVar21 + 1;
      pcVar10 = pcVar10 + 1;
    } while( true );
  }
  uVar14 = uVar14 + 1;
  if (uVar14 == uVar8) goto LAB_010e4e38;
  goto LAB_010e4b4c;
LAB_010e4bd4:
  local_70 = (long *)sqlite3MPrintf(plVar24,"database %s is already in use",s);
  goto LAB_010e4c34;
}

