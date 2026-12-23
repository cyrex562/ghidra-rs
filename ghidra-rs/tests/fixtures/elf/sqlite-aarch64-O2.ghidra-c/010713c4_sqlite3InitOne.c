
uint sqlite3InitOne(long param_1,ulong param_2,undefined8 param_3,undefined4 param_4)

{
  long lVar1;
  long *plVar2;
  char cVar3;
  char cVar4;
  char cVar5;
  char cVar6;
  byte bVar7;
  ushort uVar8;
  uint uVar9;
  code *pcVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  undefined8 *puVar14;
  int iVar15;
  ulong uVar16;
  char *pcVar17;
  long lVar18;
  uint *puVar19;
  long lVar20;
  long lVar21;
  byte bVar22;
  uint uVar23;
  uint *puVar24;
  undefined1 *puVar25;
  uint uVar26;
  uint *puVar27;
  byte *pbVar28;
  char *pcVar29;
  undefined8 uVar30;
  long lVar31;
  long local_b8;
  undefined8 uStack_b0;
  int local_a8;
  uint local_a4;
  undefined4 local_a0;
  undefined4 uStack_9c;
  undefined4 local_98;
  char *local_90;
  char *pcStack_88;
  char *local_80;
  char *pcStack_78;
  char *local_70;
  undefined8 uStack_68;
  
  *(undefined1 *)(param_1 + 0xc5) = 1;
  iVar15 = (int)param_2;
  pcVar17 = "sqlite_temp_master";
  if (iVar15 != 1) {
    pcVar17 = "sqlite_master";
  }
  pcStack_78 = "1";
  local_70 = "CREATE TABLE x(type text,name text,tbl_name text,rootpage int,sql text)";
  uStack_68 = 0;
  uVar11 = *(uint *)(param_1 + 0x2c);
  local_90 = "table";
  local_a4 = 0;
  uStack_9c = 0;
  local_98 = 0;
  local_b8 = param_1;
  uStack_b0 = param_3;
  local_a8 = iVar15;
  local_a0 = param_4;
  pcStack_88 = pcVar17;
  local_80 = pcVar17;
  sqlite3InitCallback(&local_b8,param_2,&local_90);
  *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & (uVar11 | 0xffffffbf);
  uVar11 = local_a4;
  if (local_a4 == 0) {
    lVar20 = *(long *)(param_1 + 0x20);
    lVar31 = (long)iVar15;
    lVar18 = lVar20 + lVar31 * 0x20;
    puVar14 = *(undefined8 **)(lVar18 + 8);
    if (puVar14 == (undefined8 *)0x0) {
      uVar11 = 0;
      *(ushort *)(*(long *)(lVar20 + 0x38) + 0x72) =
           *(ushort *)(*(long *)(lVar20 + 0x38) + 0x72) | 1;
      goto LAB_01071620;
    }
    uVar30 = *puVar14;
    lVar21 = puVar14[1];
    cVar3 = *(char *)(puVar14 + 2);
    *(undefined8 *)(lVar21 + 8) = uVar30;
    if (cVar3 == '\0') {
      uVar11 = sqlite3BtreeBeginTrans(puVar14,0,0);
      if ((int)uVar11 < 0x65) {
        if (uVar11 == 0) {
          uVar30 = **(undefined8 **)(lVar18 + 8);
          lVar21 = (*(undefined8 **)(lVar18 + 8))[1];
          goto LAB_01071574;
        }
        if (uVar11 != 100) goto LAB_010716cc;
        pcVar17 = "another row available";
      }
      else if (uVar11 == 0x65) {
        pcVar17 = "no more rows available";
      }
      else if (uVar11 == 0x204) {
        pcVar17 = "abort due to ROLLBACK";
      }
      else {
LAB_010716cc:
        uVar12 = uVar11 & 0xff;
        if ((uVar12 < 0x1d) && ((1L << ((ulong)uVar12 & 0x3f) & 0x1410004U) == 0)) {
          pcVar17 = (&sqlite3ErrStr_aMsg)[uVar12];
        }
        else {
          pcVar17 = "unknown error";
        }
      }
      sqlite3SetString(param_3,param_1,pcVar17);
      goto LAB_0107146c;
    }
LAB_01071574:
    *(undefined8 *)(lVar21 + 8) = uVar30;
    puVar19 = *(uint **)(lVar18 + 0x18);
    lVar21 = *(long *)(*(long *)(lVar21 + 0x18) + 0x50);
    if ((*(byte *)(param_1 + 0x33) >> 1 & 1) == 0) {
      cVar4 = *(char *)(lVar21 + 0x38);
      cVar5 = *(char *)(lVar21 + 0x39);
      cVar6 = *(char *)(lVar21 + 0x3a);
      bVar7 = *(byte *)(lVar21 + 0x3b);
      uVar23 = (*(uint *)(lVar21 + 0x28) & 0xff00ff00) >> 8 |
               (*(uint *)(lVar21 + 0x28) & 0xff00ff) << 8;
      uVar11 = (*(uint *)(lVar21 + 0x2c) & 0xff00ff00) >> 8 |
               (*(uint *)(lVar21 + 0x2c) & 0xff00ff) << 8;
      uVar11 = uVar11 >> 0x10 | uVar11 << 0x10;
      uVar12 = (*(uint *)(lVar21 + 0x30) & 0xff00ff00) >> 8 |
               (*(uint *)(lVar21 + 0x30) & 0xff00ff) << 8;
      uVar12 = uVar12 >> 0x10 | uVar12 << 0x10;
      *puVar19 = uVar23 >> 0x10 | uVar23 << 0x10;
      if (((cVar4 == '\0' && cVar5 == '\0') && cVar6 == '\0') && bVar7 == 0) {
        bVar22 = *(byte *)(param_1 + 0x60);
        goto LAB_010717c0;
      }
      if ((iVar15 == 0) && ((*(byte *)(param_1 + 0x2c) >> 6 & 1) == 0)) {
        uVar23 = bVar7 & 3;
        puVar24 = (uint *)(param_1 + 0x260);
        if ((bVar7 & 3) == 0) {
          uVar23 = 1;
        }
        bVar22 = (byte)uVar23;
        *(byte *)(param_1 + 0x60) = bVar22;
        if (*(long *)(param_1 + 0x270) == 0) {
          puVar27 = (uint *)(param_1 + 0x264);
        }
        else {
          uVar26 = *puVar24;
          uVar9 = 0;
          if (uVar26 != 0) {
            uVar9 = 0x2eb35835 / uVar26;
          }
          puVar24 = (uint *)(*(long *)(param_1 + 0x270) +
                            (ulong)(0x2eb35835 - uVar9 * uVar26) * 0x10);
          puVar27 = puVar24;
        }
        uVar26 = *puVar27;
        if (uVar26 != 0) {
          puVar25 = (undefined1 *)(puVar24 + 2);
LAB_01071748:
          puVar25 = *(undefined1 **)puVar25;
          uVar26 = uVar26 - 1;
          pcVar29 = "BINARY";
          pbVar28 = *(byte **)((long)puVar25 + 0x18);
          do {
            bVar7 = *pbVar28;
            if (bVar7 == *pcVar29) {
              if (bVar7 == 0) goto LAB_010717a0;
            }
            else if (sqlite3UpperToLower[bVar7] != sqlite3UpperToLower[(byte)*pcVar29])
            goto LAB_0107178c;
            pbVar28 = pbVar28 + 1;
            pcVar29 = pcVar29 + 1;
          } while( true );
        }
        puVar25 = findElementWithHash_nullElement;
        goto LAB_010717a0;
      }
      bVar22 = *(byte *)(param_1 + 0x60);
      if ((bVar7 & 3) == bVar22) goto LAB_010717c0;
      pcVar17 = "attached databases must use the same text encoding as main database";
LAB_01071868:
      sqlite3SetString(param_3,param_1,pcVar17);
      uVar11 = 1;
    }
    else {
      bVar22 = *(byte *)(param_1 + 0x60);
      uVar12 = 0;
      uVar11 = 0;
      *puVar19 = 0;
LAB_010717c0:
      *(byte *)((long)puVar19 + 0x71) = bVar22;
      if (puVar19[0x1d] == 0) {
        plVar2 = (long *)(*(long **)(lVar18 + 8))[1];
        uVar23 = 0x7fffffff;
        if (uVar12 != 0x80000000) {
          uVar23 = -uVar12;
        }
        if (-1 < (int)uVar12) {
          uVar23 = uVar12;
        }
        uVar16 = (ulong)uVar23;
        plVar2[1] = **(long **)(lVar18 + 8);
        uVar12 = 0xfffff830;
        if (uVar23 != 0) {
          uVar12 = uVar23;
        }
        lVar21 = *(long *)(*plVar2 + 0x118);
        puVar19[0x1d] = uVar12;
        pcVar10 = DAT_01118618;
        *(uint *)(lVar21 + 0x1c) = uVar12;
        if ((int)uVar12 < 0) {
          lVar1 = (long)*(int *)(lVar21 + 0x28) + (long)*(int *)(lVar21 + 0x24);
          uVar16 = 0;
          if (lVar1 != 0) {
            uVar16 = ((long)(int)uVar12 * -0x400) / lVar1;
          }
          if (999999999 < (long)uVar16) {
            uVar16 = 1000000000;
          }
        }
        (*pcVar10)(*(undefined8 *)(lVar21 + 0x40),uVar16);
        puVar19 = *(uint **)(lVar18 + 0x18);
      }
      *(char *)(puVar19 + 0x1c) = (char)uVar11;
      if ((uVar11 & 0xff) == 0) {
        *(undefined1 *)(puVar19 + 0x1c) = 1;
      }
      else if (4 < (uVar11 & 0xff)) {
        pcVar17 = "unsupported file format";
        goto LAB_01071868;
      }
      if ((iVar15 == 0) && (3 < (int)uVar11)) {
        *(ulong *)(param_1 + 0x30) = *(ulong *)(param_1 + 0x30) & 0xfffffffffffffffd;
      }
      local_98 = *(undefined4 *)(*(long *)(*(long *)(lVar18 + 8) + 8) + 0x40);
      puVar14 = (undefined8 *)
                sqlite3MPrintf(param_1,"SELECT*FROM\"%w\".%s ORDER BY rowid",
                               *(undefined8 *)(*(long *)(param_1 + 0x20) + lVar31 * 0x20),pcVar17);
      uVar30 = *(undefined8 *)(param_1 + 0x1f0);
      *(undefined8 *)(param_1 + 0x1f0) = 0;
      uVar12 = sqlite3_exec(param_1,puVar14,sqlite3InitCallback,&local_b8,0);
      *(undefined8 *)(param_1 + 0x1f0) = uVar30;
      uVar11 = local_a4;
      if (uVar12 != 0) {
        uVar11 = uVar12;
      }
      if (puVar14 != (undefined8 *)0x0) {
        if (*(long *)(param_1 + 0x2f8) == 0) {
          if (puVar14 < *(undefined8 **)(param_1 + 0x1e8)) {
            if (puVar14 < *(undefined8 **)(param_1 + 0x1d8)) {
              if (puVar14 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01071948;
              uVar30 = *(undefined8 *)(param_1 + 0x1c0);
              *(undefined8 **)(param_1 + 0x1c0) = puVar14;
            }
            else {
              uVar30 = *(undefined8 *)(param_1 + 0x1d0);
              *(undefined8 **)(param_1 + 0x1d0) = puVar14;
            }
            *puVar14 = uVar30;
          }
          else {
LAB_01071948:
            if (sqlite3Config != 0) {
              iVar13 = (*DAT_01118580)(puVar14);
              sqlite3Stat = sqlite3Stat - iVar13;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar14);
          }
        }
        else {
          measureAllocationSize(param_1,puVar14);
        }
      }
      if (uVar11 == 0) {
        sqlite3AnalysisLoad(param_1,param_2 & 0xffffffff);
        if (*(char *)(param_1 + 99) != '\0') goto LAB_010719ec;
LAB_01071a30:
        uVar11 = 0;
        lVar18 = *(long *)(*(long *)(param_1 + 0x20) + lVar31 * 0x20 + 0x18);
        *(ushort *)(lVar18 + 0x72) = *(ushort *)(lVar18 + 0x72) | 1;
      }
      else if (*(char *)(param_1 + 99) == '\0') {
        if ((*(byte *)(param_1 + 0x33) >> 3 & 1) != 0) goto LAB_01071a30;
      }
      else {
LAB_010719ec:
        sqlite3ResetAllSchemasOfConnection(param_1);
        lVar20 = *(long *)(param_1 + 0x20);
        uVar11 = 7;
      }
    }
    if (cVar3 == '\0') {
      puVar14 = *(undefined8 **)(lVar20 + lVar31 * 0x20 + 8);
      *(undefined8 *)(puVar14[1] + 8) = *puVar14;
      iVar13 = sqlite3BtreeCommitPhaseOne(puVar14,0);
      if (iVar13 == 0) {
        sqlite3BtreeCommitPhaseTwo(puVar14,0);
      }
    }
  }
LAB_0107146c:
  if (uVar11 != 0) {
    if ((((uVar11 == 0xc0a) || (uVar11 == 7)) && (*(char *)(param_1 + 99) == '\0')) &&
       (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      if (*(long *)(param_1 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      }
    }
    if (-1 < iVar15) {
      lVar18 = *(long *)(*(long *)(param_1 + 0x20) + 0x38);
      lVar20 = *(long *)(*(long *)(param_1 + 0x20) + (param_2 & 0xffffffff) * 0x20 + 0x18);
      *(ushort *)(lVar20 + 0x72) = *(ushort *)(lVar20 + 0x72) | 8;
      uVar8 = *(ushort *)(lVar18 + 0x72);
      *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xffffffef;
      *(ushort *)(lVar18 + 0x72) = uVar8 | 8;
    }
    if ((*(int *)(param_1 + 0x48) == 0) && (iVar15 = *(int *)(param_1 + 0x28), 0 < iVar15)) {
      lVar18 = 0;
      lVar20 = 0x18;
      do {
        if ((*(ushort *)(*(long *)(*(long *)(param_1 + 0x20) + lVar20) + 0x72) >> 3 & 1) != 0) {
          sqlite3SchemaClear();
          iVar15 = *(int *)(param_1 + 0x28);
        }
        lVar18 = lVar18 + 1;
        lVar20 = lVar20 + 0x20;
      } while (lVar18 < iVar15);
    }
  }
LAB_01071620:
  *(undefined1 *)(param_1 + 0xc5) = 0;
  return uVar11;
LAB_0107178c:
  if (uVar26 == 0) goto code_r0x01071790;
  goto LAB_01071748;
code_r0x01071790:
  puVar25 = findElementWithHash_nullElement;
LAB_010717a0:
  lVar21 = 0;
  if (*(long *)((long)puVar25 + 0x10) != 0) {
    lVar21 = *(long *)((long)puVar25 + 0x10) + (ulong)uVar23 * 0x28 + -0x28;
  }
  *(long *)(param_1 + 0x10) = lVar21;
  goto LAB_010717c0;
}

