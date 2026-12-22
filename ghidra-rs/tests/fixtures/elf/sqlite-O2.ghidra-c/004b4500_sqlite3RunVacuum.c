
int sqlite3RunVacuum(long *param_1,long param_2,int param_3,long param_4)

{
  undefined1 uVar1;
  byte bVar2;
  char cVar3;
  ushort uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  ulong uVar8;
  long *plVar9;
  long *plVar10;
  long lVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  long lVar17;
  undefined8 *puVar18;
  ulong uVar19;
  char *pcVar20;
  long lVar21;
  uint uVar22;
  ulong uVar23;
  long lVar24;
  undefined8 uVar25;
  long *plVar26;
  byte *pbVar27;
  long in_FS_OFFSET;
  bool bVar28;
  byte bVar29;
  undefined1 local_b8;
  long local_88;
  long *local_80;
  undefined4 local_70;
  long local_68;
  long *plStack_60;
  long local_40;
  
  bVar29 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)(param_2 + 0x61) == '\0') {
    if (*param_1 != 0) {
      sqlite3DbFreeNN(param_2);
    }
    lVar17 = sqlite3DbStrDup(param_2,"cannot VACUUM from within a transaction");
  }
  else {
    if (*(int *)(param_2 + 0xd0) < 2) {
      uVar15 = *(uint *)(param_2 + 0x4c);
      if (param_4 == 0) {
        pcVar20 = "";
      }
      else {
        uVar4 = *(ushort *)(param_4 + 8);
        if (aType_70[uVar4 & 0x3f] != '\x03') {
          if (*param_1 != 0) {
            sqlite3DbFreeNN(param_2);
          }
          lVar17 = sqlite3DbStrDup(param_2,"non-text filename");
          goto LAB_004b4589;
        }
        uVar16 = uVar15;
        if (((~(uint)uVar4 & 0x202) == 0) && (*(char *)(param_4 + 10) == '\x01')) {
          pcVar20 = *(char **)(param_4 + 0x10);
        }
        else if ((uVar4 & 1) == 0) {
          pcVar20 = (char *)valueToText(param_4,1);
          uVar16 = *(uint *)(param_2 + 0x4c);
        }
        else {
          pcVar20 = (char *)0x0;
        }
        *(uint *)(param_2 + 0x4c) = uVar16 & 0xfffffffe | 6;
      }
      uVar16 = *(uint *)(param_2 + 0x2c);
      uVar8 = *(ulong *)(param_2 + 0x30);
      bVar28 = true;
      uVar1 = *(undefined1 *)(param_2 + 0x6a);
      *(undefined1 *)(param_2 + 0x6a) = 0;
      uVar12 = *(undefined8 *)(param_2 + 0x78);
      uVar13 = *(undefined8 *)(param_2 + 0x80);
      *(uint *)(param_2 + 0x2c) = uVar16 | 6;
      *(ulong *)(param_2 + 0x30) = uVar8 & 0xfffffffeefffafff | 0x201;
      puVar18 = (undefined8 *)((long)param_3 * 0x20 + *(long *)(param_2 + 0x20));
      plVar9 = (long *)puVar18[1];
      uVar25 = *puVar18;
      if (*(char *)(*(long *)plVar9[1] + 0x10) == '\0') {
        bVar28 = *(char *)(*(long *)plVar9[1] + 0x14) != '\0';
      }
      iVar5 = *(int *)(param_2 + 0x28);
      iVar14 = execSqlF(param_2,param_1,"ATTACH %Q AS vacuum_db",pcVar20);
      *(uint *)(param_2 + 0x4c) = uVar15;
      if (iVar14 == 0) {
        lVar21 = *(long *)(param_2 + 0x20);
        lVar17 = lVar21 + (long)iVar5 * 0x20;
        plVar10 = *(long **)(lVar17 + 8);
        plVar26 = (long *)plVar10[1];
        if (param_4 == 0) {
LAB_004b4728:
          lVar24 = plVar9[1];
          *(long *)(lVar24 + 8) = *plVar9;
          bVar2 = *(byte *)(lVar24 + 0x26);
          iVar6 = *(int *)(lVar24 + 0x34);
          iVar7 = *(int *)(lVar24 + 0x38);
          sqlite3BtreeSetCacheSize_isra_0
                    (*plVar10,plVar26,
                     *(undefined4 *)(*(long *)(lVar21 + 0x18 + (long)param_3 * 0x20) + 0x74));
          plVar26 = (long *)plVar9[1];
          plVar26[1] = *plVar9;
          lVar21 = *(long *)(*plVar26 + 0x118);
          uVar19 = (ulong)*(int *)(lVar21 + 0x1c);
          if ((*(int *)(lVar21 + 0x1c) < 0) &&
             (uVar19 = (long)(uVar19 * -0x400) /
                       (long)(*(int *)(lVar21 + 0x28) + *(int *)(lVar21 + 0x24)),
             1000000000 < (long)uVar19)) {
            uVar19 = 1000000000;
          }
          plVar26 = (long *)plVar10[1];
          lVar24 = *plVar10;
          uVar23 = (ulong)*(uint *)(lVar21 + 0x20);
          if ((int)*(uint *)(lVar21 + 0x20) <= (int)uVar19) {
            uVar23 = uVar19 & 0xffffffff;
          }
          sqlite3BtreeSetSpillSize_isra_0(lVar24,plVar26,uVar23);
          lVar21 = *plVar26;
          plVar26[1] = lVar24;
          *(byte *)(lVar21 + 0x19) = *(byte *)(lVar21 + 0x19) & 0xfe;
          *(undefined4 *)(lVar21 + 0xb) = 1;
          *(undefined1 *)(lVar21 + 0xf) = 0;
          iVar14 = execSql(param_2,param_1,"BEGIN");
          if (iVar14 == 0) {
            iVar14 = sqlite3BtreeBeginTrans(plVar9,(param_4 == 0) * '\x02',0);
            if (iVar14 == 0) {
              uVar22 = iVar6 - iVar7;
              uVar15 = (uint)bVar2;
              if ((int)(uint)bVar2 <= (int)uVar22) {
                uVar15 = uVar22;
              }
              plVar26 = (long *)plVar9[1];
              if ((*(char *)(*plVar26 + 9) == '\x05') && (param_4 == 0)) {
                *(undefined4 *)(param_2 + 0x70) = 0;
              }
              iVar14 = sqlite3BtreeSetPageSize_isra_0
                                 (*plVar10,plVar10[1],*(undefined4 *)((long)plVar26 + 0x34),uVar15,0
                                 );
              if ((iVar14 != 0) ||
                 (((!bVar28 &&
                   (iVar14 = sqlite3BtreeSetPageSize_isra_0
                                       (*plVar10,plVar10[1],*(undefined4 *)(param_2 + 0x70),uVar15,0
                                       ), iVar14 != 0)) || (*(char *)(param_2 + 99) != '\0')))) {
                iVar14 = 7;
              }
              else {
                cVar3 = *(char *)(param_2 + 0x66);
                bVar28 = cVar3 != '\0';
                if (cVar3 < '\0') {
                  lVar21 = plVar9[1];
                  *(long *)(lVar21 + 8) = *plVar9;
                  bVar28 = false;
                  iVar14 = 0;
                  if (*(char *)(lVar21 + 0x21) != '\0') {
                    bVar28 = true;
                    iVar14 = 2 - (uint)(*(char *)(lVar21 + 0x22) == '\0');
                  }
                }
                else {
                  iVar14 = (int)cVar3;
                }
                lVar21 = plVar10[1];
                *(long *)(lVar21 + 8) = *plVar10;
                if (((*(byte *)(lVar21 + 0x28) & 2) == 0) ||
                   ((bool)*(char *)(lVar21 + 0x21) == bVar28)) {
                  *(bool *)(lVar21 + 0x21) = bVar28;
                  *(bool *)(lVar21 + 0x22) = iVar14 == 2;
                }
                local_b8 = (undefined1)iVar5;
                *(undefined1 *)(param_2 + 0xc4) = local_b8;
                iVar14 = execSqlF(param_2,param_1,
                                  "SELECT sql FROM \"%w\".sqlite_schema WHERE type=\'table\'AND name<>\'sqlite_sequence\' AND coalesce(rootpage,1)>0"
                                  ,uVar25);
                if ((iVar14 == 0) &&
                   (iVar14 = execSqlF(param_2,param_1,
                                      "SELECT sql FROM \"%w\".sqlite_schema WHERE type=\'index\'",
                                      uVar25), iVar14 == 0)) {
                  *(undefined1 *)(param_2 + 0xc4) = 0;
                  iVar14 = execSqlF(param_2,param_1,
                                    "SELECT\'INSERT INTO vacuum_db.\'||quote(name)||\' SELECT*FROM\"%w\".\'||quote(name)FROM vacuum_db.sqlite_schema WHERE type=\'table\'AND coalesce(rootpage,1)>0"
                                    ,uVar25);
                  *(uint *)(param_2 + 0x2c) = *(uint *)(param_2 + 0x2c) & 0xfffffffb;
                  if ((iVar14 == 0) &&
                     (iVar14 = execSqlF(param_2,param_1,
                                        "INSERT INTO vacuum_db.sqlite_schema SELECT*FROM \"%w\".sqlite_schema WHERE type IN(\'view\',\'trigger\') OR(type=\'table\'AND rootpage=0)"
                                        ,uVar25), iVar14 == 0)) {
                    pbVar27 = &aCopy_17;
                    do {
                      bVar2 = *pbVar27;
                      plVar26 = (long *)plVar9[1];
                      plVar26[1] = *plVar9;
                      if (bVar2 == 0xf) {
                        uVar22 = *(int *)((long)plVar9 + 0x1c) + *(int *)(*plVar26 + 0x84);
                      }
                      else {
                        uVar22 = *(uint *)(*(long *)(plVar26[3] + 0x50) +
                                          (long)(int)((uint)bVar2 * 4 + 0x24));
                        uVar22 = uVar22 >> 0x18 | (uVar22 & 0xff0000) >> 8 | (uVar22 & 0xff00) << 8
                                 | uVar22 << 0x18;
                      }
                      iVar14 = sqlite3BtreeUpdateMeta_isra_0
                                         (*plVar10,plVar10[1],bVar2,pbVar27[1] + uVar22);
                      if (iVar14 != 0) goto LAB_004b4a30;
                      pbVar27 = pbVar27 + 2;
                    } while (pbVar27 != &DAT_004bb842);
                    if (param_4 == 0) {
                      plVar26 = (long *)plVar9[1];
                      lVar21 = *plVar10;
                      lVar24 = plVar10[1];
                      plVar26[1] = *plVar9;
                      lVar11 = *plVar26;
                      *(long *)(lVar24 + 8) = lVar21;
                      plVar26 = *(long **)(lVar11 + 0x48);
                      lVar21 = *plVar26;
                      if (lVar21 != 0) {
                        local_88 = (long)*(int *)(lVar24 + 0x34) * (ulong)*(uint *)(lVar24 + 0x40);
                        iVar14 = (**(code **)(lVar21 + 0x50))(plVar26,0xb);
                        if ((iVar14 != 0xc) && (iVar14 != 0)) goto LAB_004b4a30;
                      }
                      plVar26 = &local_88;
                      for (lVar21 = 0x12; lVar21 != 0; lVar21 = lVar21 + -1) {
                        *(undefined4 *)plVar26 = 0;
                        plVar26 = (long *)((long)plVar26 + (ulong)bVar29 * -8 + 4);
                      }
                      local_68 = *plVar10;
                      local_70 = 1;
                      local_80 = plVar9;
                      plStack_60 = plVar10;
                      sqlite3_backup_step(&local_88,0x7fffffff);
                      iVar14 = sqlite3_backup_finish(&local_88);
                      if (iVar14 != 0) {
                        lVar21 = *(long *)local_80[1];
                        if (*(char *)(lVar21 + 0x10) == '\0') {
                          *(int *)(lVar21 + 0x84) = *(int *)(lVar21 + 0x84) + 1;
                          for (lVar24 = *(long *)(lVar21 + 0x70); lVar24 != 0;
                              lVar24 = *(long *)(lVar24 + 0x40)) {
                            *(undefined4 *)(lVar24 + 0x18) = 1;
                          }
                          sqlite3PcacheTruncate(*(undefined8 *)(lVar21 + 0x118),0);
                        }
                        goto LAB_004b4a30;
                      }
                      *(ushort *)(plVar9[1] + 0x28) = *(ushort *)(plVar9[1] + 0x28) & 0xfffd;
                    }
                    *(long *)(plVar10[1] + 8) = *plVar10;
                    if (((((char)plVar10[2] != '\x02') ||
                         (iVar14 = sqlite3BtreeCommitPhaseOne_part_0(plVar10,0), iVar14 == 0)) &&
                        (iVar14 = sqlite3BtreeCommitPhaseTwo(plVar10,0), iVar14 == 0)) &&
                       (param_4 == 0)) {
                      lVar21 = plVar10[1];
                      *(long *)(lVar21 + 8) = *plVar10;
                      uVar25 = 0;
                      if (*(char *)(lVar21 + 0x21) != '\0') {
                        if (*(char *)(lVar21 + 0x22) == '\0') {
                          uVar25 = 1;
                        }
                        else {
                          uVar25 = 2;
                        }
                      }
                      sqlite3BtreeSetAutoVacuum_isra_0(*plVar9,plVar9[1],uVar25);
                      iVar14 = sqlite3BtreeSetPageSize_isra_0
                                         (*plVar9,plVar9[1],*(undefined4 *)(lVar21 + 0x34),uVar15,1)
                      ;
                    }
                  }
                }
              }
            }
          }
        }
        else {
          local_88 = 0;
          lVar24 = **(long **)(*plVar26 + 0x48);
          if (lVar24 == 0) {
LAB_004b4724:
            *(uint *)(param_2 + 0x2c) = *(uint *)(param_2 + 0x2c) | 8;
            goto LAB_004b4728;
          }
          iVar14 = (**(code **)(lVar24 + 0x30))(*(long **)(*plVar26 + 0x48),&local_88);
          if ((iVar14 == 0) && (local_88 < 1)) {
            lVar21 = *(long *)(param_2 + 0x20);
            plVar26 = (long *)plVar10[1];
            goto LAB_004b4724;
          }
          if (*param_1 != 0) {
            sqlite3DbFreeNN(param_2);
          }
          iVar14 = 1;
          lVar21 = sqlite3DbStrDup(param_2,"output file already exists");
          *param_1 = lVar21;
        }
LAB_004b4a30:
        *(undefined1 *)(param_2 + 0xc4) = 0;
        *(uint *)(param_2 + 0x2c) = uVar16;
        *(undefined8 *)(param_2 + 0x78) = uVar12;
        *(undefined8 *)(param_2 + 0x80) = uVar13;
        *(ulong *)(param_2 + 0x30) = uVar8;
        *(undefined1 *)(param_2 + 0x6a) = uVar1;
        sqlite3BtreeSetPageSize_isra_0(*plVar9,plVar9[1],0xffffffff,0,1);
        *(undefined1 *)(param_2 + 0x61) = 1;
        sqlite3BtreeClose_isra_0(*(undefined8 *)(lVar17 + 8));
        *(undefined8 *)(lVar17 + 8) = 0;
        *(undefined8 *)(lVar17 + 0x18) = 0;
      }
      else {
        *(undefined1 *)(param_2 + 0xc4) = 0;
        *(uint *)(param_2 + 0x2c) = uVar16;
        *(undefined8 *)(param_2 + 0x78) = uVar12;
        *(undefined8 *)(param_2 + 0x80) = uVar13;
        *(ulong *)(param_2 + 0x30) = uVar8;
        *(undefined1 *)(param_2 + 0x6a) = uVar1;
        sqlite3BtreeSetPageSize_isra_0(*plVar9,plVar9[1],0xffffffff,0,1);
        *(undefined1 *)(param_2 + 0x61) = 1;
      }
      sqlite3ResetAllSchemasOfConnection(param_2);
      goto LAB_004b4592;
    }
    if (*param_1 != 0) {
      sqlite3DbFreeNN(param_2);
    }
    lVar17 = sqlite3DbStrDup(param_2,"cannot VACUUM - SQL statements in progress");
  }
LAB_004b4589:
  *param_1 = lVar17;
  iVar14 = 1;
LAB_004b4592:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar14;
}

