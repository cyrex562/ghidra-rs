
int sqlite3RunVacuum(undefined8 param_1,long param_2,int param_3,long param_4)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined1 uVar4;
  byte bVar5;
  undefined1 uVar6;
  ushort uVar7;
  int iVar8;
  code *pcVar9;
  bool bVar10;
  int iVar11;
  ulong uVar12;
  char *pcVar13;
  uint uVar14;
  undefined4 uVar15;
  uint uVar16;
  long *plVar17;
  long lVar18;
  long *plVar19;
  long lVar20;
  long lVar21;
  uint uVar22;
  long lVar23;
  long lVar24;
  long *plVar25;
  int *piVar26;
  undefined8 *puVar27;
  ulong uVar28;
  undefined8 uVar29;
  long lVar30;
  int local_6c;
  long local_68;
  
  if (*(char *)(param_2 + 0x61) == '\0') {
    pcVar13 = "cannot VACUUM from within a transaction";
LAB_010729c8:
    sqlite3SetString(param_1,param_2,pcVar13);
    return 1;
  }
  if (1 < *(int *)(param_2 + 0xd0)) {
    pcVar13 = "cannot VACUUM - SQL statements in progress";
    goto LAB_010729c8;
  }
  uVar22 = *(uint *)(param_2 + 0x4c);
  if (param_4 == 0) {
    pcVar13 = "";
  }
  else {
    uVar7 = *(ushort *)(param_4 + 8);
    if ((1L << ((ulong)uVar7 & 0x3f) & 0x4000400040004U) == 0) {
      pcVar13 = "non-text filename";
      goto LAB_010729c8;
    }
    if ((((uVar7 ^ 0xffff) & 0x202) == 0) && (*(char *)(param_4 + 10) == '\x01')) {
      pcVar13 = *(char **)(param_4 + 0x10);
LAB_01072a60:
      uVar14 = uVar22;
    }
    else {
      if ((uVar7 & 1) != 0) {
        pcVar13 = (char *)0x0;
        goto LAB_01072a60;
      }
      pcVar13 = (char *)valueToText(param_4,1);
      uVar14 = *(uint *)(param_2 + 0x4c);
    }
    *(uint *)(param_2 + 0x4c) = uVar14 & 0xfffffff8 | 6;
  }
  uVar14 = *(uint *)(param_2 + 0x2c);
  uVar28 = *(ulong *)(param_2 + 0x30);
  puVar27 = (undefined8 *)(*(long *)(param_2 + 0x20) + (long)param_3 * 0x20);
  *(uint *)(param_2 + 0x2c) = uVar14 | 6;
  bVar10 = false;
  plVar25 = (long *)puVar27[1];
  uVar2 = *(undefined8 *)(param_2 + 0x78);
  uVar3 = *(undefined8 *)(param_2 + 0x80);
  plVar19 = (long *)plVar25[1];
  *(ulong *)(param_2 + 0x30) = uVar28 & 0xfffffffeefffadfe | 0x201;
  uVar4 = *(undefined1 *)(param_2 + 0x6a);
  *(undefined1 *)(param_2 + 0x6a) = 0;
  if (*(char *)(*plVar19 + 0x10) == '\0') {
    bVar10 = *(char *)(*plVar19 + 0x14) == '\0';
  }
  uVar29 = *puVar27;
  iVar8 = *(int *)(param_2 + 0x28);
  iVar11 = execSqlF(param_2,param_1,"ATTACH %Q AS vacuum_db",pcVar13);
  *(uint *)(param_2 + 0x4c) = uVar22;
  if (iVar11 == 0) {
    lVar18 = *(long *)(param_2 + 0x20);
    lVar30 = lVar18 + (long)iVar8 * 0x20;
    plVar19 = *(long **)(lVar30 + 8);
    if (param_4 != 0) {
      local_68 = 0;
      lVar20 = **(long **)(*(long *)plVar19[1] + 0x48);
      if (lVar20 != 0) {
        iVar11 = (**(code **)(lVar20 + 0x30))(*(long **)(*(long *)plVar19[1] + 0x48),&local_68);
        if ((iVar11 != 0) || (0 < local_68)) {
          sqlite3SetString(param_1,param_2,"output file already exists");
          iVar11 = 1;
          goto LAB_01072d28;
        }
        lVar18 = *(long *)(param_2 + 0x20);
      }
      *(uint *)(param_2 + 0x2c) = *(uint *)(param_2 + 0x2c) | 8;
    }
    lVar21 = plVar25[1];
    lVar20 = *plVar19;
    plVar17 = (long *)plVar19[1];
    lVar18 = *(long *)(lVar18 + (long)param_3 * 0x20 + 0x18);
    iVar11 = *(int *)(lVar21 + 0x34);
    iVar1 = *(int *)(lVar21 + 0x38);
    lVar24 = *plVar17;
    *(long *)(lVar21 + 8) = *plVar25;
    uVar16 = *(uint *)(lVar18 + 0x74);
    uVar12 = (ulong)uVar16;
    plVar17[1] = lVar20;
    pcVar9 = DAT_01118618;
    uVar22 = iVar11 - iVar1;
    bVar5 = *(byte *)(lVar21 + 0x26);
    lVar18 = *(long *)(lVar24 + 0x118);
    *(uint *)(lVar18 + 0x1c) = uVar16;
    if ((int)uVar22 <= (int)(uint)bVar5) {
      uVar22 = (uint)bVar5;
    }
    if ((int)uVar16 < 0) {
      lVar20 = (long)*(int *)(lVar18 + 0x28) + (long)*(int *)(lVar18 + 0x24);
      uVar12 = 0;
      if (lVar20 != 0) {
        uVar12 = ((long)(int)uVar16 * -0x400) / lVar20;
      }
      if (999999999 < (long)uVar12) {
        uVar12 = 1000000000;
      }
    }
    (*pcVar9)(*(undefined8 *)(lVar18 + 0x40),uVar12);
    plVar17 = (long *)plVar25[1];
    plVar17[1] = *plVar25;
    lVar18 = *(long *)(*plVar17 + 0x118);
    iVar11 = *(int *)(lVar18 + 0x1c);
    if (iVar11 < 0) {
      lVar20 = (long)*(int *)(lVar18 + 0x28) + (long)*(int *)(lVar18 + 0x24);
      lVar21 = 0;
      if (lVar20 != 0) {
        lVar21 = ((long)iVar11 * -0x400) / lVar20;
      }
      if (999999999 < lVar21) {
        lVar21 = 1000000000;
      }
      iVar11 = (int)lVar21;
    }
    if (iVar11 <= *(int *)(lVar18 + 0x20)) {
      iVar11 = *(int *)(lVar18 + 0x20);
    }
    lVar18 = *plVar19;
    plVar17 = (long *)plVar19[1];
    lVar20 = *plVar17;
    if (iVar11 != 0) {
      lVar21 = *(long *)(lVar20 + 0x118);
      if (iVar11 < 0) {
        lVar23 = (long)iVar11;
        lVar24 = (long)*(int *)(lVar21 + 0x28) + (long)*(int *)(lVar21 + 0x24);
        iVar11 = 0;
        if (lVar24 != 0) {
          iVar11 = (int)((lVar23 * -0x400) / lVar24);
        }
      }
      *(int *)(lVar21 + 0x20) = iVar11;
    }
    plVar17[1] = lVar18;
    *(undefined1 *)(lVar20 + 0xb) = 1;
    *(undefined4 *)(lVar20 + 0xc) = 0;
    *(byte *)(lVar20 + 0x19) = *(byte *)(lVar20 + 0x19) & 0xfe;
    iVar11 = execSql(param_2,param_1,"BEGIN");
    if (iVar11 == 0) {
      uVar15 = 2;
      if (param_4 != 0) {
        uVar15 = 0;
      }
      iVar11 = sqlite3BtreeBeginTrans(plVar25,uVar15,0);
      if (iVar11 == 0) {
        plVar17 = (long *)plVar25[1];
        if ((param_4 == 0) && (*(char *)(*plVar17 + 9) == '\x05')) {
          *(undefined4 *)(param_2 + 0x70) = 0;
        }
        iVar11 = sqlite3BtreeSetPageSize(plVar19,*(undefined4 *)((long)plVar17 + 0x34),uVar22,0);
        if ((iVar11 != 0) ||
           (((bVar10 &&
             (iVar11 = sqlite3BtreeSetPageSize(plVar19,*(undefined4 *)(param_2 + 0x70),uVar22,0),
             iVar11 != 0)) || (*(char *)(param_2 + 99) != '\0')))) {
          iVar11 = 7;
        }
        else {
          uVar12 = (ulong)*(char *)(param_2 + 0x66);
          if (*(char *)(param_2 + 0x66) < '\0') {
            lVar18 = plVar25[1];
            *(long *)(lVar18 + 8) = *plVar25;
            if (*(char *)(lVar18 + 0x21) == '\0') {
              uVar12 = 0;
            }
            else {
              uVar16 = 1;
              if (*(char *)(lVar18 + 0x22) != '\0') {
                uVar16 = 2;
              }
              uVar12 = (ulong)uVar16;
            }
          }
          sqlite3BtreeSetAutoVacuum(plVar19,uVar12);
          *(char *)(param_2 + 0xc4) = (char)iVar8;
          iVar11 = execSqlF(param_2,param_1,
                            "SELECT sql FROM \"%w\".sqlite_schema WHERE type=\'table\'AND name<>\'sqlite_sequence\' AND coalesce(rootpage,1)>0"
                            ,uVar29);
          if ((iVar11 == 0) &&
             (iVar11 = execSqlF(param_2,param_1,
                                "SELECT sql FROM \"%w\".sqlite_schema WHERE type=\'index\'",uVar29),
             iVar11 == 0)) {
            *(undefined1 *)(param_2 + 0xc4) = 0;
            iVar11 = execSqlF(param_2,param_1,
                              "SELECT\'INSERT INTO vacuum_db.\'||quote(name)||\' SELECT*FROM\"%w\".\'||quote(name)FROM vacuum_db.sqlite_schema WHERE type=\'table\'AND coalesce(rootpage,1)>0"
                              ,uVar29);
            *(uint *)(param_2 + 0x2c) = *(uint *)(param_2 + 0x2c) & 0xfffffffb;
            if ((iVar11 == 0) &&
               (iVar11 = execSqlF(param_2,param_1,
                                  "INSERT INTO vacuum_db.sqlite_schema SELECT*FROM \"%w\".sqlite_schema WHERE type IN(\'view\',\'trigger\') OR(type=\'table\'AND rootpage=0)"
                                  ,uVar29), iVar11 == 0)) {
              uVar12 = 0;
              do {
                uVar6 = (&sqlite3RunVacuum_aCopy)[uVar12];
                sqlite3BtreeGetMeta(plVar25,uVar6,&local_6c);
                iVar11 = sqlite3BtreeUpdateMeta
                                   (plVar19,uVar6,local_6c + (uint)(byte)(&DAT_010085b7)[uVar12]);
                if (iVar11 != 0) goto LAB_01072d28;
                bVar10 = uVar12 < 8;
                uVar12 = uVar12 + 2;
              } while (bVar10);
              if (param_4 == 0) {
                iVar11 = sqlite3BtreeCopyFile(plVar25,plVar19);
                if ((iVar11 == 0) && (iVar11 = sqlite3BtreeCommit(plVar19), iVar11 == 0)) {
                  lVar18 = plVar19[1];
                  *(long *)(lVar18 + 8) = *plVar19;
                  if (*(char *)(lVar18 + 0x21) == '\0') {
                    uVar15 = 0;
                  }
                  else {
                    uVar15 = 1;
                    if (*(char *)(lVar18 + 0x22) != '\0') {
                      uVar15 = 2;
                    }
                  }
                  sqlite3BtreeSetAutoVacuum(plVar25,uVar15);
                  iVar11 = sqlite3BtreeSetPageSize
                                     (plVar25,*(undefined4 *)(plVar19[1] + 0x34),uVar22,1);
                }
              }
              else {
                iVar11 = sqlite3BtreeCommit(plVar19);
              }
            }
          }
        }
      }
    }
  }
  else {
    lVar30 = 0;
  }
LAB_01072d28:
  puVar27 = (undefined8 *)plVar25[1];
  *(undefined1 *)(param_2 + 0xc4) = 0;
  *(undefined8 *)(param_2 + 0x78) = uVar2;
  *(undefined8 *)(param_2 + 0x80) = uVar3;
  *(uint *)(param_2 + 0x2c) = uVar14;
  *(ulong *)(param_2 + 0x30) = uVar28;
  *(undefined1 *)(param_2 + 0x6a) = uVar4;
  lVar18 = *plVar25;
  *(undefined1 *)((long)puVar27 + 0x26) = 0;
  puVar27[1] = lVar18;
  if ((*(byte *)(puVar27 + 5) >> 1 & 1) == 0) {
    piVar26 = (int *)((long)puVar27 + 0x34);
    uVar22 = *piVar26 - *(int *)(puVar27 + 7) &
             (*piVar26 - *(int *)(puVar27 + 7) >> 0x1f ^ 0xffffffffU);
    sqlite3PagerSetPagesize(*puVar27,piVar26,uVar22);
    *(ushort *)(puVar27 + 5) = *(ushort *)(puVar27 + 5) | 2;
    *(uint *)(puVar27 + 7) = *piVar26 - (uVar22 & 0xffff);
  }
  *(undefined1 *)(param_2 + 0x61) = 1;
  if (lVar30 != 0) {
    sqlite3BtreeClose(*(undefined8 *)(lVar30 + 8));
    *(undefined8 *)(lVar30 + 8) = 0;
    *(undefined8 *)(lVar30 + 0x18) = 0;
  }
  sqlite3ResetAllSchemasOfConnection(param_2);
  return iVar11;
}

