
void FUN_140070e50(ulonglong *param_1,int *param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  byte *pbVar3;
  byte bVar4;
  longlong *plVar5;
  byte *pbVar6;
  longlong lVar7;
  undefined8 uVar8;
  ulonglong *puVar9;
  ulonglong uVar10;
  byte *pbVar11;
  int iVar12;
  longlong lVar13;
  longlong *plVar14;
  byte bVar15;
  ulonglong *puVar16;
  int iVar17;
  
  uVar1 = *param_1;
  if (*(char *)(uVar1 + 99) != '\0') {
LAB_140070e6e:
    FUN_1400504b0(uVar1,param_2);
    return;
  }
  if (*(longlong *)(param_2 + 2) == 0) {
    plVar5 = (longlong *)(param_2 + 4);
  }
  else {
    plVar5 = (longlong *)(*(longlong *)(uVar1 + 0x20) + 0x18);
    lVar13 = -0x100000000;
    do {
      lVar13 = lVar13 + 0x100000000;
      lVar7 = *plVar5;
      plVar5 = plVar5 + 4;
    } while (lVar7 != *(longlong *)(param_2 + 2));
    plVar5 = (longlong *)(*(longlong *)(uVar1 + 0x20) + (lVar13 >> 0x1b));
  }
  plVar5 = (longlong *)FUN_140011020((longlong *)param_1,0,*(byte **)(param_2 + 6),*plVar5);
  if (plVar5 == (longlong *)0x0) goto LAB_140070e6e;
  if (plVar5[0xc] == 0) {
    iVar17 = -0x8000;
  }
  else {
    plVar14 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
    iVar17 = -1;
    do {
      iVar17 = iVar17 + 1;
      lVar13 = *plVar14;
      plVar14 = plVar14 + 4;
    } while (lVar13 != plVar5[0xc]);
  }
  if ((param_3 == (undefined8 *)0x0) ||
     (puVar2 = (undefined8 *)*param_3, puVar2 == (undefined8 *)0x0)) goto LAB_140070e6e;
  lVar13 = *(longlong *)(*(longlong *)(uVar1 + 0x20) + (longlong)iVar17 * 0x20);
  uVar10 = (ulonglong)*(uint *)(param_3 + 1);
  pbVar6 = (byte *)FUN_14001cfd0(uVar1,uVar10 + 1);
  if (pbVar6 == (byte *)0x0) goto LAB_140070e6e;
  FUN_1400d2d90((undefined8 *)pbVar6,puVar2,uVar10);
  pbVar6[uVar10] = 0;
  bVar15 = *pbVar6;
  if ((char)(&DAT_1400fd560)[bVar15] < '\0') {
    bVar4 = 0x5d;
    if (bVar15 != 0x5b) {
      bVar4 = bVar15;
    }
    iVar12 = 1;
    uVar10 = 0;
    do {
      bVar15 = pbVar6[iVar12];
      if (pbVar6[iVar12] == bVar4) {
        if (pbVar6[(longlong)iVar12 + 1] != bVar4) goto LAB_140070ffb;
        iVar12 = iVar12 + 1;
        bVar15 = bVar4;
      }
      pbVar6[uVar10] = bVar15;
      uVar10 = uVar10 + 1;
      iVar12 = iVar12 + 1;
    } while( true );
  }
  goto LAB_140071002;
LAB_140070ffb:
  pbVar6[uVar10 & 0xffffffff] = 0;
LAB_140071002:
  lVar7 = FUN_14001a970(uVar1,pbVar6,lVar13);
  if (((lVar7 == 0) && (lVar7 = FUN_14004f0d0(uVar1,pbVar6,lVar13), lVar7 == 0)) &&
     (uVar8 = FUN_1400810a0(uVar1,plVar5,(longlong)pbVar6), (int)uVar8 == 0)) {
    uVar8 = FUN_1400c4710((longlong *)param_1,plVar5);
    if (((int)uVar8 == 0) &&
       (uVar8 = FUN_1400808a0((longlong *)param_1,pbVar6,0x1400ff68a,(longlong)pbVar6),
       (int)uVar8 == 0)) {
      if (*(char *)((longlong)plVar5 + 0x3f) == '\x02') goto LAB_14007104c;
      uVar10 = FUN_140080800((longlong *)param_1);
      if (((int)uVar10 == 0) && (iVar12 = FUN_140088650(param_1,plVar5), iVar12 == 0)) {
        if (*(char *)((longlong)plVar5 + 0x3f) == '\x01') {
          puVar9 = (ulonglong *)(plVar5 + 10);
          do {
            puVar16 = (ulonglong *)*puVar9;
            puVar9 = puVar16 + 5;
          } while (*puVar16 != uVar1);
          if (*(longlong *)(*(longlong *)puVar16[2] + 0x98) == 0) {
            puVar16 = (ulonglong *)0x0;
          }
        }
        else {
          puVar16 = (ulonglong *)0x0;
        }
        plVar14 = (longlong *)FUN_140073ba0((longlong *)param_1);
        if (plVar14 != (longlong *)0x0) {
          puVar9 = (ulonglong *)param_1[0x14];
          if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
            puVar9 = param_1;
          }
          *(undefined1 *)((longlong)puVar9 + 0x21) = 1;
          pbVar3 = (byte *)*plVar5;
          bVar15 = *pbVar3;
          if (pbVar3 != (byte *)0xffffffffffffffff && bVar15 != 0) {
            pbVar11 = pbVar3;
            do {
              if (bVar15 < 0xc0) {
                pbVar11 = pbVar11 + 1;
                bVar15 = *pbVar11;
              }
              else {
                do {
                  bVar15 = pbVar11[1];
                  pbVar11 = pbVar11 + 1;
                } while ((char)bVar15 < -0x40);
              }
            } while ((bVar15 != 0) && (pbVar11 != (byte *)0xffffffffffffffff));
          }
          FUN_140082750((longlong *)param_1,
                        "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_table(%Q, type, name, sql, %Q, %Q, %d) WHERE (type!=\'index\' OR tbl_name=%Q COLLATE nocase)AND   name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\'"
                        ,lVar13,lVar13);
          FUN_140082750((longlong *)param_1,
                        "UPDATE %Q.sqlite_master SET tbl_name = %Q, name = CASE WHEN type=\'table\' THEN %Q WHEN name LIKE \'sqliteX_autoindex%%\' ESCAPE \'X\'      AND type=\'index\' THEN \'sqlite_autoindex_\' || %Q || substr(name,%d+18) ELSE name END WHERE tbl_name=%Q COLLATE nocase AND (type=\'table\' OR type=\'index\' OR type=\'trigger\');"
                        ,lVar13,pbVar6);
          lVar7 = FUN_14001a970(uVar1,(byte *)"sqlite_sequence",lVar13);
          if (lVar7 != 0) {
            FUN_140082750((longlong *)param_1,
                          "UPDATE \"%w\".sqlite_sequence set name = %Q WHERE name = %Q",lVar13,
                          pbVar6);
          }
          if (iVar17 != 1) {
            FUN_140082750((longlong *)param_1,
                          "UPDATE sqlite_temp_schema SET sql = sqlite_rename_table(%Q, type, name, sql, %Q, %Q, 1), tbl_name = CASE WHEN tbl_name=%Q COLLATE nocase AND   sqlite_rename_test(%Q, sql, type, name, 1, \'after rename\', 0) THEN %Q ELSE tbl_name END WHERE type IN (\'view\', \'trigger\')"
                          ,lVar13,pbVar3);
          }
          if (puVar16 != (ulonglong *)0x0) {
            iVar12 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar12;
            FUN_1400744a0(plVar14,iVar12,(longlong *)pbVar6);
            FUN_140073cc0(plVar14,0xad,iVar12,0,0,(longlong *)puVar16,0xfffffff4);
          }
          FUN_1400c4910((longlong *)param_1,iVar17,1);
          FUN_1400c49f0((longlong *)param_1,lVar13,(uint)(iVar17 == 1),"after rename");
        }
      }
    }
  }
  else {
LAB_14007104c:
    FUN_1400117e0((longlong *)param_1);
  }
  FUN_1400504b0(uVar1,param_2);
  if (*(longlong *)(uVar1 + 0x300) != 0) {
    FUN_14001cf80(uVar1,(ulonglong)pbVar6);
    return;
  }
  if (*(byte **)(uVar1 + 0x1f0) <= pbVar6) {
LAB_1400710a0:
    if (DAT_14011ca28 != 0) {
      iVar17 = (*DAT_14011ca60)(pbVar6);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar17;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0001400710d6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(pbVar6);
    return;
  }
  if (pbVar6 < *(byte **)(uVar1 + 0x1e0)) {
    if (pbVar6 < *(byte **)(uVar1 + 0x1e8)) goto LAB_1400710a0;
    *(undefined8 *)pbVar6 = *(undefined8 *)(uVar1 + 0x1c8);
    *(byte **)(uVar1 + 0x1c8) = pbVar6;
  }
  else {
    *(undefined8 *)pbVar6 = *(undefined8 *)(uVar1 + 0x1d8);
    *(byte **)(uVar1 + 0x1d8) = pbVar6;
  }
  return;
}

