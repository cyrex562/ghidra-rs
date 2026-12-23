
void sqlite3Insert(long *param_1,long param_2,long param_3,long *param_4,uint param_5,long *param_6)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  long *plVar7;
  byte bVar8;
  char cVar9;
  char cVar10;
  byte bVar11;
  undefined4 uVar12;
  undefined6 uVar13;
  short sVar14;
  short sVar15;
  short sVar16;
  undefined4 uVar17;
  bool bVar18;
  bool bVar19;
  int iVar20;
  undefined4 uVar21;
  uint uVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  uint uVar26;
  int iVar27;
  undefined8 *puVar28;
  long *plVar29;
  char *pcVar30;
  undefined8 uVar31;
  undefined8 *puVar32;
  undefined4 *puVar33;
  int iVar34;
  ulong uVar35;
  long lVar36;
  ulong uVar37;
  undefined1 *puVar38;
  int *piVar39;
  long lVar40;
  byte *pbVar41;
  long lVar42;
  uint *puVar43;
  byte *pbVar44;
  long lVar45;
  ushort *puVar46;
  int iVar47;
  long lVar48;
  ushort *puVar49;
  ushort *puVar50;
  ushort *puVar51;
  ushort *puVar52;
  ushort *puVar53;
  ushort *puVar54;
  ushort *puVar55;
  ushort *puVar56;
  ushort *puVar57;
  ulong uVar58;
  ulong uVar59;
  long lVar60;
  long *plVar61;
  int *piVar62;
  ulong uVar63;
  int *piVar64;
  uint uVar65;
  int iVar66;
  int iVar67;
  short sVar68;
  ushort uVar69;
  int iVar70;
  int iVar71;
  int iVar72;
  int iVar73;
  int iVar74;
  int iVar75;
  int iVar76;
  int iVar77;
  int iVar78;
  int iVar79;
  int iVar80;
  int local_170;
  int iStack_16c;
  int local_15c;
  int local_154;
  int local_134;
  long *local_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 uStack_b0;
  undefined8 uStack_a8;
  uint local_9c;
  undefined1 local_98 [4];
  int local_94;
  undefined4 uStack_90;
  int local_8c;
  int iStack_88;
  undefined8 local_80;
  undefined8 local_70;
  
  lVar60 = *param_1;
  local_70 = 0;
  if (((int)param_1[6] != 0) || (*(char *)(lVar60 + 99) != '\0')) {
    sqlite3SrcListDelete(lVar60);
    piVar64 = (int *)0x0;
    goto LAB_01092ad0;
  }
  local_94 = 0;
  if (((param_3 == 0) || ((*(byte *)(param_3 + 5) >> 1 & 1) == 0)) ||
     (*(long *)(param_3 + 0x50) != 0)) {
    piVar62 = (int *)0x0;
  }
  else {
    piVar62 = *(int **)(param_3 + 0x20);
    *(undefined8 *)(param_3 + 0x20) = 0;
    clearSelect(lVar60,param_3,1);
    param_3 = 0;
  }
  plVar61 = (long *)(param_2 + 8);
  if (*plVar61 == 0) {
    puVar28 = (undefined8 *)(param_2 + 0x10);
  }
  else {
    lVar40 = -0x100000000;
    plVar29 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar48 = *plVar29;
      lVar40 = lVar40 + 0x100000000;
      plVar29 = plVar29 + 4;
    } while (lVar48 != *plVar61);
    puVar28 = (undefined8 *)(*(long *)(*param_1 + 0x20) + (lVar40 >> 0x1b));
  }
  puVar28 = (undefined8 *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar28);
  lVar40 = *(long *)(param_2 + 0x28);
  if ((lVar40 != 0) &&
     (((lVar48 = *param_1, lVar48 != 0 && (*(long *)(lVar48 + 0x2f8) != 0)) ||
      (iVar20 = *(int *)(lVar40 + 0x2c) + -1, *(int *)(lVar40 + 0x2c) = iVar20, iVar20 == 0)))) {
    deleteTable(lVar48,lVar40);
  }
  *(undefined8 **)(param_2 + 0x28) = puVar28;
  if (puVar28 == (undefined8 *)0x0) {
    piVar64 = (int *)0x0;
LAB_01092dc4:
    sqlite3SrcListDelete(lVar60,param_2);
    if (piVar62 == (int *)0x0) goto LAB_01092ad0;
  }
  else {
    *(int *)((long)puVar28 + 0x2c) = *(int *)((long)puVar28 + 0x2c) + 1;
    if ((*(ushort *)(param_2 + 0x45) >> 1 & 1) != 0) {
      puVar32 = (undefined8 *)puVar28[2];
      if (puVar32 != (undefined8 *)0x0) {
LAB_01092c90:
        pbVar41 = (byte *)*puVar32;
        pbVar44 = *(byte **)(param_2 + 0x68);
        do {
          bVar8 = *pbVar41;
          if (bVar8 == *pbVar44) {
            if (bVar8 == 0) {
              *(undefined8 **)(param_2 + 0x70) = puVar32;
              goto LAB_01092d18;
            }
          }
          else if (sqlite3UpperToLower[bVar8] != sqlite3UpperToLower[*pbVar44]) goto LAB_01092ccc;
          pbVar41 = pbVar41 + 1;
          pbVar44 = pbVar44 + 1;
        } while( true );
      }
LAB_01092cd4:
      sqlite3ErrorMsg(param_1,"no such index: %s",*(byte **)(param_2 + 0x68),0);
      piVar64 = (int *)0x0;
      *(undefined1 *)((long)param_1 + 0x1d) = 1;
      goto LAB_01092dc4;
    }
LAB_01092d18:
    if (puVar28[0xc] == 0) {
      uVar63 = 0xffff8000;
    }
    else {
      uVar63 = 0xffffffff;
      plVar29 = (long *)(*(long *)(lVar60 + 0x20) + 0x18);
      do {
        lVar40 = *plVar29;
        uVar63 = (ulong)((int)uVar63 + 1);
        plVar29 = plVar29 + 4;
      } while (lVar40 != puVar28[0xc]);
    }
    lVar40 = *param_1;
    if (((*(code **)(lVar40 + 0x1f0) != (code *)0x0) && (*(char *)(lVar40 + 0xc5) == '\0')) &&
       (*(char *)((long)param_1 + 0x10c) == '\0')) {
      uVar22 = (**(code **)(lVar40 + 0x1f0))
                         (*(undefined8 *)(lVar40 + 0x1f8),0x12,*puVar28,0,
                          *(undefined8 *)
                           (*(long *)(lVar60 + 0x20) +
                           (-(uVar63 >> 0x1f) & 0xffffffe000000000 | uVar63 << 5)),param_1[0x2a]);
      if (uVar22 == 1) {
        uVar21 = 0x17;
        pcVar30 = "not authorized";
      }
      else {
        if ((uVar22 & 0xfffffffd) == 0) {
          if (uVar22 == 0) goto LAB_01092d64;
          goto LAB_01092db8;
        }
        uVar21 = 1;
        pcVar30 = "authorizer malfunction";
      }
      sqlite3ErrorMsg(param_1,pcVar30);
      piVar64 = (int *)0x0;
      *(undefined4 *)(param_1 + 3) = uVar21;
      goto LAB_01092dc4;
    }
LAB_01092d64:
    uVar22 = *(uint *)(puVar28 + 6);
    lVar40 = sqlite3TriggersExist(param_1,puVar28,0x7e,0,&local_9c);
    cVar9 = *(char *)((long)puVar28 + 0x3f);
    iVar20 = sqlite3ViewGetColumnNames(param_1,puVar28);
    if (((iVar20 != 0) || (iVar20 = sqlite3IsReadOnly(param_1,puVar28,local_9c), iVar20 != 0)) ||
       (plVar29 = (long *)sqlite3GetVdbe(param_1), plVar29 == (long *)0x0)) {
LAB_01092db8:
      piVar64 = (int *)0x0;
      goto LAB_01092dc4;
    }
    if (*(char *)((long)param_1 + 0x1e) == '\0') {
      *(ushort *)((long)plVar29 + 0xce) = *(ushort *)((long)plVar29 + 0xce) | 0x10;
    }
    sqlite3BeginWriteOperation(param_1,param_3 != 0 || lVar40 != 0,uVar63);
    if ((param_4 == (long *)0x0) &&
       (iVar20 = xferOptimization(param_1,puVar28,param_3,param_5,uVar63), iVar20 != 0)) {
      local_15c = 0;
      piVar64 = (int *)0x0;
LAB_01093034:
      if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_1[0x15] == 0)) &&
         (param_1[0x13] != 0)) {
        autoIncrementEnd();
      }
      if (local_15c != 0) {
        sqlite3VdbeAddOp2(plVar29,0x51,local_15c,1);
        sqlite3VdbeSetNumCols(plVar29,1);
        if (*(char *)(*plVar29 + 99) == '\0') {
          sqlite3VdbeMemSetStr(plVar29[0x14],"rows inserted",0xffffffffffffffff,1,0);
        }
      }
      goto LAB_01092dc4;
    }
    uVar21 = autoIncBegin(param_1,uVar63,puVar28);
    iVar27 = (int)param_1[7];
    sVar68 = *(short *)((long)puVar28 + 0x36);
    iVar20 = iVar27 + 1;
    iVar47 = iVar27 + 1 + (int)sVar68;
    *(int *)(param_1 + 7) = iVar47;
    iVar34 = iVar27 + 1;
    if (*(char *)((long)puVar28 + 0x3f) == '\x01') {
      iVar47 = iVar47 + 1;
      iVar34 = iVar27 + 2;
      *(int *)(param_1 + 7) = iVar47;
    }
    bVar18 = (*(ushort *)(puVar28 + 6) & 0x440) == 0;
    if (param_4 == (long *)0x0) {
LAB_01092f68:
      uVar59 = 0xffffffff;
    }
    else {
      uVar26 = *(uint *)(param_4 + 1);
      uVar58 = (ulong)uVar26;
      if ((int)uVar26 < 1) goto LAB_01092f68;
      lVar48 = *param_4;
      if (uVar26 == 1) {
        uVar35 = 0;
LAB_01093104:
        lVar36 = uVar58 - uVar35;
        puVar33 = (undefined4 *)(lVar48 + uVar35 * 0x10 + 8);
        do {
          lVar36 = lVar36 + -1;
          *puVar33 = 0xffffffff;
          puVar33 = puVar33 + 4;
        } while (lVar36 != 0);
      }
      else {
        uVar35 = uVar58 & 0x7ffffffe;
        uVar59 = uVar58 & 0x7ffffffe;
        puVar33 = (undefined4 *)(lVar48 + 0x18);
        do {
          uVar59 = uVar59 - 2;
          puVar33[-4] = 0xffffffff;
          *puVar33 = 0xffffffff;
          puVar33 = puVar33 + 8;
        } while (uVar59 != 0);
        if (uVar35 != uVar58) goto LAB_01093104;
      }
      lVar48 = *param_4;
      uVar35 = 0;
      uVar59 = 0xffffffff;
      do {
        plVar7 = (long *)(lVar48 + uVar35 * 0x10);
        lVar36 = *plVar7;
        uVar26 = (uint)uVar35;
        if (0 < sVar68) {
          lVar42 = puVar28[1];
          uVar37 = 0;
LAB_01093184:
          lVar45 = 0;
          do {
            bVar8 = *(byte *)(lVar36 + lVar45);
            bVar11 = *(byte *)(*(long *)(lVar42 + uVar37 * 0x10) + lVar45);
            if (bVar8 == bVar11) {
              if (bVar8 == 0) {
                *(int *)(plVar7 + 1) = (int)uVar37;
                if ((*(byte *)(lVar42 + uVar37 * 0x10 + 0xe) & 0x60) != 0) {
                  sqlite3ErrorMsg(param_1,"cannot INSERT into generated column \"%s\"");
                  goto LAB_01092db8;
                }
                if (uVar37 != (long)*(short *)((long)puVar28 + 0x34)) {
                  uVar26 = (uint)uVar59;
                }
                if (uVar35 != (uVar37 & 0xffffffff)) {
                  bVar18 = false;
                }
                goto LAB_01093160;
              }
            }
            else if (sqlite3UpperToLower[bVar8] != sqlite3UpperToLower[bVar11]) goto LAB_010931c0;
            lVar45 = lVar45 + 1;
          } while( true );
        }
LAB_010931cc:
        iVar27 = sqlite3IsRowid(lVar36);
        if ((iVar27 == 0) || ((uVar22 >> 7 & 1) != 0)) {
          sqlite3ErrorMsg(param_1,"table %S has no column named %s",plVar61,lVar36);
          piVar64 = (int *)0x0;
          *(undefined1 *)((long)param_1 + 0x1d) = 1;
          goto LAB_01092dc4;
        }
        bVar18 = false;
LAB_01093160:
        uVar59 = (ulong)uVar26;
        uVar35 = uVar35 + 1;
      } while (uVar35 != uVar58);
    }
    iVar27 = iVar34 + 1;
    if (param_3 != 0) {
      iVar47 = iVar47 + 1;
      *(int *)(param_1 + 7) = iVar47;
      iVar24 = (int)plVar29[0x13];
      sqlite3VdbeAddOp3(plVar29,0xd,iVar47,0,iVar24 + 1);
      local_8c = 0;
      if (bVar18) {
        local_8c = iVar27;
      }
      local_98[0] = 0xd;
      uStack_90 = 0;
      local_80 = 0;
      iStack_88 = (int)*(short *)((long)puVar28 + 0x36);
      local_94 = iVar47;
      iVar23 = sqlite3Select(param_1,param_3,local_98);
      local_154 = local_8c;
      if (iVar23 != 0) goto LAB_01092db8;
      if ((*(char *)(lVar60 + 99) != '\0') || ((int)param_1[6] != 0)) {
        piVar64 = (int *)0x0;
        goto LAB_01092dc4;
      }
      sqlite3VdbeEndCoroutine(plVar29,iVar47);
      if (*(char *)(*plVar29 + 99) == '\0') {
        iVar47 = (int)plVar29[0x13] + -1;
        if (-1 < iVar24) {
          iVar47 = iVar24;
        }
        puVar38 = (undefined1 *)(plVar29[0x12] + (long)iVar47 * 0x18);
      }
      else {
        puVar38 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar38 + 8) = (int)plVar29[0x13];
      iVar47 = **(int **)(param_3 + 0x20);
      if ((lVar40 == 0) && (iVar24 = readsTable(param_1,uVar63,puVar28), iVar24 == 0)) {
        bVar18 = true;
        local_134 = 0;
      }
      else {
        local_134 = *(int *)((long)param_1 + 0x34);
        cVar10 = *(char *)((long)param_1 + 0x1f);
        *(int *)((long)param_1 + 0x34) = local_134 + 1;
        if (cVar10 == '\0') {
          iVar24 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar24;
LAB_010933d4:
          iVar23 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar23;
        }
        else {
          *(byte *)((long)param_1 + 0x1f) = cVar10 - 1U;
          iVar24 = *(int *)((long)param_1 + (ulong)(byte)(cVar10 - 1U) * 4 + 200);
          if (cVar10 == '\x01') goto LAB_010933d4;
          *(byte *)((long)param_1 + 0x1f) = cVar10 - 2U;
          iVar23 = *(int *)((long)param_1 + (ulong)(byte)(cVar10 - 2U) * 4 + 200);
        }
        sqlite3VdbeAddOp2(plVar29,0x73,local_134,iVar47);
        iVar25 = sqlite3VdbeAddOp1(plVar29,0xe,local_94);
        sqlite3VdbeAddOp3(plVar29,0x5f,local_154,iVar47,iVar24);
        sqlite3VdbeAddOp2(plVar29,0x7d,local_134,iVar23);
        sqlite3VdbeAddOp3(plVar29,0x7e,local_134,iVar24,iVar23);
        sqlite3VdbeGoto(plVar29,iVar25);
        if (*(char *)(*plVar29 + 99) == '\0') {
          iVar66 = (int)plVar29[0x13] + -1;
          if (-1 < iVar25) {
            iVar66 = iVar25;
          }
          puVar38 = (undefined1 *)(plVar29[0x12] + (long)iVar66 * 0x18);
        }
        else {
          puVar38 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar38 + 8) = (int)plVar29[0x13];
        if (iVar24 != 0) {
          bVar8 = *(byte *)((long)param_1 + 0x1f);
          if (bVar8 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar8 + 1;
            *(int *)((long)param_1 + (ulong)bVar8 * 4 + 200) = iVar24;
          }
        }
        if (iVar23 != 0) {
          bVar8 = *(byte *)((long)param_1 + 0x1f);
          if (bVar8 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar8 + 1;
            *(int *)((long)param_1 + (ulong)bVar8 * 4 + 200) = iVar23;
          }
        }
        bVar18 = false;
      }
joined_r0x0109409c:
      if ((param_4 == (long *)0x0) && (0 < iVar47)) {
        sVar68 = *(short *)((long)puVar28 + 0x34);
        uVar59 = (ulong)sVar68;
        if ((-1 < sVar68) && (((*(uint *)(puVar28 + 6) & 0x60) != 0 && (sVar68 != 0)))) {
          lVar48 = puVar28[1];
          uVar26 = (uint)sVar68;
          if (uVar26 < 4) {
            uVar58 = (ulong)uVar26;
            uVar35 = uVar59;
          }
          else {
            uVar65 = (uint)sVar68;
            if (uVar26 < 0x10) {
              uVar63 = 0;
            }
            else {
              iVar23 = 0;
              iVar25 = 0;
              iVar66 = 0;
              iVar67 = 0;
              iVar70 = 0;
              iVar71 = 0;
              iVar72 = 0;
              iVar73 = 0;
              iVar74 = 0;
              iVar75 = 0;
              iVar76 = 0;
              iVar77 = 0;
              iVar78 = 0;
              iVar79 = 0;
              uVar63 = uVar59 & 0x7ff0;
              puVar46 = (ushort *)(lVar48 + uVar59 * 0x10 + -0x72);
              uVar58 = uVar59 & 0x7ff0;
              iVar24 = 0;
              do {
                puVar1 = puVar46 + 0x38;
                puVar50 = puVar46 + -8;
                puVar51 = puVar46 + 0x30;
                puVar52 = puVar46 + -0x10;
                uVar58 = uVar58 - 0x10;
                puVar2 = puVar46 + 0x28;
                puVar53 = puVar46 + -0x18;
                puVar3 = puVar46 + 0x20;
                puVar54 = puVar46 + -0x20;
                puVar4 = puVar46 + 0x18;
                puVar55 = puVar46 + -0x28;
                puVar5 = puVar46 + 0x10;
                puVar56 = puVar46 + -0x30;
                puVar6 = puVar46 + 8;
                puVar57 = puVar46 + -0x38;
                puVar49 = puVar46 + -0x40;
                uVar69 = *puVar46;
                puVar46 = puVar46 + -0x80;
                sVar68 = -(ushort)((*puVar55 & 0x60) != 0);
                sVar14 = -(ushort)((*puVar56 & 0x60) != 0);
                sVar15 = -(ushort)((*puVar57 & 0x60) != 0);
                sVar16 = -(ushort)((*puVar49 & 0x60) != 0);
                iVar72 = iVar72 + (short)-(ushort)((*puVar4 & 0x60) != 0);
                iVar73 = iVar73 + (short)-(ushort)((*puVar5 & 0x60) != 0);
                iVar74 = iVar74 + (short)-(ushort)((*puVar6 & 0x60) != 0);
                iVar75 = iVar75 + (short)-(ushort)((uVar69 & 0x60) != 0);
                uVar65 = uVar65 + (int)(short)-(ushort)((*puVar1 & 0x60) != 0);
                iVar24 = iVar24 + (short)-(ushort)((*puVar51 & 0x60) != 0);
                iVar23 = iVar23 + (short)-(ushort)((*puVar2 & 0x60) != 0);
                iVar25 = iVar25 + (short)-(ushort)((*puVar3 & 0x60) != 0);
                uVar12 = CONCAT13((char)((ushort)sVar14 >> 8),CONCAT12((char)sVar14,sVar68));
                uVar13 = CONCAT15((char)((ushort)sVar15 >> 8),CONCAT14((char)sVar15,uVar12));
                iVar76 = iVar76 + sVar68;
                iVar77 = iVar77 + (short)((uint)uVar12 >> 0x10);
                iVar78 = iVar78 + (short)((uint6)uVar13 >> 0x20);
                iVar79 = iVar79 + (short)(CONCAT17((char)((ushort)sVar16 >> 8),
                                                   CONCAT16((char)sVar16,uVar13)) >> 0x30);
                iVar66 = iVar66 + (short)-(ushort)((*puVar50 & 0x60) != 0);
                iVar67 = iVar67 + (short)-(ushort)((*puVar52 & 0x60) != 0);
                iVar70 = iVar70 + (short)-(ushort)((*puVar53 & 0x60) != 0);
                iVar71 = iVar71 + (short)-(ushort)((*puVar54 & 0x60) != 0);
              } while (uVar58 != 0);
              uVar65 = iVar66 + uVar65 + iVar76 + iVar72 + iVar67 + iVar24 + iVar77 + iVar73 +
                       iVar70 + iVar23 + iVar78 + iVar74 + iVar71 + iVar25 + iVar79 + iVar75;
              uVar58 = (ulong)uVar65;
              if (uVar63 == uVar59) {
                uVar59 = (ulong)uVar65;
                goto LAB_010936b0;
              }
              if ((uVar59 & 0xc) == 0) {
                uVar35 = uVar59 & 0xf;
                goto LAB_01093684;
              }
            }
            iVar23 = 0;
            iVar25 = 0;
            lVar36 = uVar63 - (uVar59 & 0x7ffc);
            iVar24 = 0;
            uVar35 = uVar59 & 3;
            puVar46 = (ushort *)(lVar48 + uVar63 * -0x10 + uVar59 * 0x10 + -0x12);
            do {
              puVar1 = puVar46 + 8;
              puVar50 = puVar46 + -8;
              lVar36 = lVar36 + 4;
              uVar69 = *puVar46;
              puVar51 = puVar46 + -0x10;
              puVar46 = puVar46 + -0x20;
              uVar65 = uVar65 + (int)(short)-(ushort)((*puVar1 & 0x60) != 0);
              iVar24 = iVar24 + (short)-(ushort)((uVar69 & 0x60) != 0);
              iVar23 = iVar23 + (short)-(ushort)((*puVar50 & 0x60) != 0);
              iVar25 = iVar25 + (short)-(ushort)((*puVar51 & 0x60) != 0);
            } while (lVar36 != 0);
            uVar26 = uVar65 + iVar24 + iVar23 + iVar25;
            uVar58 = (ulong)uVar26;
            bVar19 = (uVar59 & 0x7ffc) == uVar59;
            uVar59 = (ulong)uVar26;
            if (bVar19) goto LAB_010936b0;
          }
LAB_01093684:
          uVar63 = uVar35 + 1;
          puVar46 = (ushort *)(lVar48 + uVar35 * 0x10 + -2);
          uVar59 = uVar58;
          do {
            uVar63 = uVar63 - 1;
            uVar59 = (ulong)((int)uVar59 - (uint)((*puVar46 & 0x60) != 0));
            puVar46 = puVar46 + -8;
          } while (1 < uVar63);
        }
LAB_010936b0:
        iVar24 = 0;
        sVar68 = *(short *)((long)puVar28 + 0x36);
        uVar63 = (ulong)sVar68;
        uVar26 = (uint)sVar68;
        if (((*(uint *)(puVar28 + 6) & 0x62) != 0) && (0 < sVar68)) {
          lVar48 = puVar28[1];
          if (uVar26 < 5) {
            lVar36 = 0;
            iVar24 = 0;
          }
          else {
            if (uVar26 < 0x11) {
              lVar36 = 0;
              iVar24 = 0;
            }
            else {
              iVar24 = 0;
              iVar23 = 0;
              iVar25 = 0;
              iVar66 = 0;
              iVar67 = 0;
              iVar70 = 0;
              iVar71 = 0;
              iVar72 = 0;
              iVar73 = 0;
              iVar74 = 0;
              iVar75 = 0;
              iVar76 = 0;
              iVar77 = 0;
              iVar78 = 0;
              iVar79 = 0;
              iVar80 = 0;
              uVar58 = 0x10;
              if ((uVar63 & 0xf) != 0) {
                uVar58 = uVar63 & 0xf;
              }
              lVar36 = uVar63 - uVar58;
              puVar46 = (ushort *)(lVar48 + 0x8e);
              uVar35 = uVar63;
              do {
                puVar1 = puVar46 + -0x40;
                puVar49 = puVar46 + -0x38;
                puVar57 = puVar46 + -0x20;
                uVar35 = uVar35 - 0x10;
                puVar52 = puVar46 + -0x30;
                puVar53 = puVar46 + -0x28;
                puVar54 = puVar46 + -0x18;
                puVar55 = puVar46 + -0x10;
                puVar56 = puVar46 + -8;
                uVar69 = *puVar46;
                puVar51 = puVar46 + 8;
                puVar2 = puVar46 + 0x10;
                puVar3 = puVar46 + 0x18;
                puVar50 = puVar46 + 0x20;
                puVar4 = puVar46 + 0x28;
                puVar5 = puVar46 + 0x30;
                puVar6 = puVar46 + 0x38;
                puVar46 = puVar46 + 0x80;
                iVar73 = iVar73 + (uint)(-((*puVar57 & 0x62) != 0) & 1);
                iVar74 = iVar74 + (uint)(-((*puVar54 & 0x62) != 0) & 1);
                iVar75 = iVar75 + (uint)(-((*puVar55 & 0x62) != 0) & 1);
                iVar76 = iVar76 + (uint)(-((*puVar56 & 0x62) != 0) & 1);
                iVar67 = iVar67 + (uint)(-((*puVar1 & 0x62) != 0) & 1);
                iVar70 = iVar70 + (uint)(-((*puVar49 & 0x62) != 0) & 1);
                iVar71 = iVar71 + (uint)(-((*puVar52 & 0x62) != 0) & 1);
                iVar72 = iVar72 + (uint)(-((*puVar53 & 0x62) != 0) & 1);
                iVar24 = iVar24 + (uint)(-((*puVar50 & 0x62) != 0) & 1);
                iVar23 = iVar23 + (uint)(-((*puVar4 & 0x62) != 0) & 1);
                iVar25 = iVar25 + (uint)(-((*puVar5 & 0x62) != 0) & 1);
                iVar66 = iVar66 + (uint)(-((*puVar6 & 0x62) != 0) & 1);
                iVar77 = iVar77 + (uint)(-((uVar69 & 0x62) != 0) & 1);
                iVar78 = iVar78 + (uint)(-((*puVar51 & 0x62) != 0) & 1);
                iVar79 = iVar79 + (uint)(-((*puVar2 & 0x62) != 0) & 1);
                iVar80 = iVar80 + (uint)(-((*puVar3 & 0x62) != 0) & 1);
              } while (uVar58 != uVar35);
              iVar24 = iVar77 + iVar67 + iVar24 + iVar73 + iVar78 + iVar70 + iVar23 + iVar74 +
                       iVar79 + iVar71 + iVar25 + iVar75 + iVar80 + iVar72 + iVar66 + iVar76;
              if (uVar58 < 5) goto LAB_01093884;
            }
            iVar25 = 0;
            iVar66 = 0;
            iVar23 = 0;
            uVar58 = 4;
            if ((uVar63 & 3) != 0) {
              uVar58 = uVar63 & 3;
            }
            lVar42 = lVar36 * 0x10;
            lVar45 = uVar58 + lVar36;
            lVar36 = uVar63 - uVar58;
            lVar45 = lVar45 - uVar63;
            puVar46 = (ushort *)(lVar48 + lVar42 + 0x2e);
            do {
              puVar1 = puVar46 + -0x10;
              puVar51 = puVar46 + -8;
              lVar45 = lVar45 + 4;
              puVar50 = puVar46 + 8;
              uVar69 = *puVar46;
              puVar46 = puVar46 + 0x20;
              sVar68 = -(ushort)((*puVar51 & 0x62) != 0);
              uVar58 = (ulong)(CONCAT24(sVar68,CONCAT22(sVar68,-(ushort)((*puVar1 & 0x62) != 0))) &
                              0xffff0000ffff) & 0xffffffffffffff01;
              uVar58 = (ulong)CONCAT14((char)(uVar58 >> 0x20),(uint)(byte)uVar58) &
                       0xffffff01ffffffff;
              uVar35 = (ulong)CONCAT51((int5)(((uint6)(ushort)-(ushort)((*puVar50 & 0x62) != 0) <<
                                              0x20) >> 8),-((uVar69 & 0x62) != 0)) &
                       0xffffffffffffff01;
              uVar35 = (ulong)CONCAT14((char)(uVar35 >> 0x20),(uint)(byte)uVar35) &
                       0xffffff01ffffffff;
              iVar24 = iVar24 + (int)uVar58;
              iVar23 = iVar23 + (uint)(byte)(uVar58 >> 0x20);
              iVar25 = iVar25 + (int)uVar35;
              iVar66 = iVar66 + (uint)(byte)(uVar35 >> 0x20);
            } while (lVar45 != 0);
            iVar24 = iVar24 + iVar23 + iVar25 + iVar66;
          }
LAB_01093884:
          lVar42 = uVar63 - lVar36;
          puVar46 = (ushort *)(lVar48 + lVar36 * 0x10 + 0xe);
          do {
            if ((*puVar46 & 0x62) != 0) {
              iVar24 = iVar24 + 1;
            }
            lVar42 = lVar42 + -1;
            puVar46 = puVar46 + 8;
          } while (lVar42 != 0);
        }
        if (iVar47 != uVar26 - iVar24) {
          sqlite3ErrorMsg(param_1,"table %S has %d columns but %d values were supplied",plVar61,
                          uVar26 - iVar24,iVar47);
          goto LAB_01093994;
        }
      }
      else if ((param_4 != (long *)0x0) && (iVar47 != (int)param_4[1])) {
        sqlite3ErrorMsg(param_1,"%d values for %d columns",iVar47);
LAB_01093994:
        piVar64 = (int *)0x0;
        goto LAB_01092dc4;
      }
      if ((((*(byte *)(lVar60 + 0x34) & 1) == 0) || (*(char *)((long)param_1 + 0x1e) != '\0')) ||
         (param_1[0x15] != 0)) {
        local_15c = 0;
      }
      else if (*(char *)((long)param_1 + 0xc5) == '\0') {
        local_15c = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = local_15c;
        sqlite3VdbeAddOp2(plVar29,0x46,0);
      }
      else {
        local_15c = 0;
      }
      if (cVar9 == '\x02') {
        piVar64 = (int *)0x0;
      }
      else {
        uVar26 = sqlite3OpenTableAndIndices
                           (param_1,puVar28,0x65,0,0xffffffff,0,(long)&local_70 + 4,&local_70);
        uVar63 = (ulong)uVar26;
        piVar64 = (int *)sqlite3DbMallocRawNN
                                   (lVar60,(-(ulong)(uVar26 >> 0x1f) & 0xfffffffc00000000 |
                                           uVar63 << 2) + 8);
        if (piVar64 == (int *)0x0) goto LAB_01092dc4;
        iVar24 = (int)param_1[7];
        if ((int)uVar26 < 1) {
          uVar63 = 0;
        }
        else {
          plVar61 = puVar28 + 2;
          uVar58 = uVar63;
          piVar39 = piVar64;
          do {
            lVar48 = *plVar61;
            uVar58 = uVar58 - 1;
            *(int *)(param_1 + 7) = iVar24 + 1;
            *piVar39 = iVar24 + 1;
            plVar61 = (long *)(lVar48 + 0x28);
            iVar24 = (int)param_1[7] + (uint)*(ushort *)(lVar48 + 0x60);
            *(int *)(param_1 + 7) = iVar24;
            piVar39 = piVar39 + 1;
          } while (uVar58 != 0);
        }
        *(int *)(param_1 + 7) = iVar24 + 1;
        piVar64[uVar63] = iVar24 + 1;
      }
      if (param_6 != (long *)0x0) {
        if (*(char *)((long)puVar28 + 0x3f) == '\x02') {
          sqlite3ErrorMsg(param_1,"cannot UPSERT a view");
        }
        else if (*(char *)((long)puVar28 + 0x3f) == '\x01') {
          sqlite3ErrorMsg(param_1,"UPSERT not implemented for virtual table \"%s\"",*puVar28);
        }
        else {
          iVar24 = sqlite3HasExplicitNulls(param_1,*param_6);
          if (iVar24 == 0) {
            uVar12 = (undefined4)local_70;
            uVar17 = local_70._4_4_;
            *(undefined4 *)(param_2 + 0x48) = local_70._4_4_;
            plVar61 = param_6;
            do {
              plVar61[8] = param_2;
              *(undefined4 *)(plVar61 + 10) = uVar12;
              *(int *)(plVar61 + 9) = iVar27;
              *(undefined4 *)((long)plVar61 + 0x4c) = uVar17;
              if ((*plVar61 != 0) &&
                 (iVar24 = sqlite3UpsertAnalyzeTarget(param_1,param_2,plVar61), iVar24 != 0))
              goto LAB_01092dc4;
              plVar61 = (long *)plVar61[4];
            } while (plVar61 != (long *)0x0);
            goto LAB_01093a4c;
          }
        }
        goto LAB_01092dc4;
      }
LAB_01093a4c:
      uVar26 = (uint)uVar59;
      if (bVar18) {
        if (param_3 == 0) {
          local_170 = 0;
          iStack_16c = 0;
        }
        else {
          local_170 = sqlite3VdbeAddOp1(plVar29,0xe,local_94);
          if (-1 < (int)uVar26) {
            sqlite3VdbeAddOp2(plVar29,0x4e,uVar26 + local_154,iVar34);
          }
          iStack_16c = local_170;
        }
      }
      else {
        local_170 = sqlite3VdbeAddOp1(plVar29,0x26,local_134);
        iStack_16c = (int)plVar29[0x13];
      }
      sVar68 = *(short *)((long)puVar28 + 0x36);
      if (0 < sVar68) {
        uVar63 = 0;
        iVar24 = 0;
        iVar23 = iVar34;
        do {
          iVar25 = iVar23 + 1;
          if (uVar63 == (long)*(short *)((long)puVar28 + 0x34)) {
LAB_01093b2c:
            sqlite3VdbeAddOp1(plVar29,0x4a,iVar25);
LAB_01093b3c:
            iVar23 = iVar25;
          }
          else {
            lVar48 = puVar28[1] + uVar63 * 0x10;
            uVar69 = *(ushort *)(lVar48 + 0xe);
            if ((uVar69 & 0x62) == 0) {
              if (param_4 == (long *)0x0) {
                if (iVar47 == 0) {
                  uVar69 = *(ushort *)(lVar48 + 0xc);
                  if ((uVar69 != 0) && (*(char *)((long)puVar28 + 0x3f) == '\0')) goto LAB_01093cc8;
LAB_01093ca0:
                  uVar31 = 0;
LAB_01093cf8:
                  sqlite3ExprCodeFactorable(param_1,uVar31,iVar25);
                  iVar23 = iVar25;
                  goto LAB_01093b40;
                }
                uVar58 = (ulong)(uint)((int)uVar63 - iVar24);
LAB_01093c1c:
                if (bVar18) {
                  if (param_3 == 0) {
                    sqlite3ExprCode(param_1,*(undefined8 *)(piVar62 + (long)(int)uVar58 * 6 + 2),
                                    iVar25);
                  }
                  else if (local_154 != iVar27) {
                    sqlite3VdbeAddOp2(plVar29,0x4f,(int)uVar58 + local_154,iVar25);
                  }
                }
                else {
                  sqlite3VdbeAddOp3(plVar29,0x5c,local_134,uVar58,iVar25);
                }
              }
              else {
LAB_01093ba8:
                if (0 < (int)*(uint *)(param_4 + 1)) {
                  uVar58 = 0;
                  puVar43 = (uint *)(*param_4 + 8);
                  do {
                    if (uVar63 == *puVar43) goto LAB_01093c1c;
                    uVar58 = uVar58 + 1;
                    puVar43 = puVar43 + 4;
                  } while (*(uint *)(param_4 + 1) != uVar58);
                }
                uVar69 = *(ushort *)(lVar48 + 0xc);
                if ((((uVar69 == 0) || (*(char *)((long)puVar28 + 0x3f) != '\0')) ||
                    (piVar39 = (int *)puVar28[10], piVar39 == (int *)0x0)) ||
                   (*piVar39 < (int)(uint)uVar69)) {
                  uVar31 = 0;
                }
                else {
                  uVar31 = *(undefined8 *)(piVar39 + (ulong)uVar69 * 6 + -4);
                }
                sqlite3ExprCodeFactorable(param_1,uVar31,iVar25);
              }
              goto LAB_01093b3c;
            }
            iVar24 = iVar24 + 1;
            if ((uVar69 >> 5 & 1) == 0) {
              if ((uVar69 >> 6 & 1) == 0) {
                if (param_4 == (long *)0x0) {
                  uVar69 = *(ushort *)(lVar48 + 0xc);
                  if ((uVar69 == 0) || (*(char *)((long)puVar28 + 0x3f) != '\0')) goto LAB_01093ca0;
LAB_01093cc8:
                  piVar39 = (int *)puVar28[10];
                  if ((piVar39 == (int *)0x0) || (*piVar39 < (int)(uint)uVar69)) {
                    uVar31 = 0;
                  }
                  else {
                    uVar31 = *(undefined8 *)(piVar39 + (ulong)uVar69 * 6 + -4);
                  }
                  goto LAB_01093cf8;
                }
                goto LAB_01093ba8;
              }
              iVar23 = iVar25;
              if ((local_9c & 1) != 0) goto LAB_01093b2c;
            }
          }
LAB_01093b40:
          sVar68 = *(short *)((long)puVar28 + 0x36);
          uVar63 = uVar63 + 1;
        } while ((long)uVar63 < (long)sVar68);
      }
      iVar47 = *(int *)((long)param_1 + 0x44) + -1;
      *(int *)((long)param_1 + 0x44) = iVar47;
      if ((local_9c & 1) != 0) {
        iVar27 = sqlite3GetTempRange(param_1,sVar68 + 1);
        if ((int)uVar26 < 0) {
          sqlite3VdbeAddOp2(plVar29,0x46,0xffffffff,iVar27);
        }
        else {
          if (bVar18) {
            sqlite3ExprCode(param_1,*(undefined8 *)(piVar62 + (uVar59 & 0xffffffff) * 6 + 2),iVar27)
            ;
          }
          else {
            sqlite3VdbeAddOp3(plVar29,0x5c,local_134,uVar59,iVar27);
          }
          iVar24 = sqlite3VdbeAddOp1(plVar29,0x33,iVar27);
          sqlite3VdbeAddOp2(plVar29,0x46,0xffffffff,iVar27);
          if (*(char *)(*plVar29 + 99) == '\0') {
            iVar23 = (int)plVar29[0x13] + -1;
            if (-1 < iVar24) {
              iVar23 = iVar24;
            }
            puVar38 = (undefined1 *)(plVar29[0x12] + (long)iVar23 * 0x18);
          }
          else {
            puVar38 = &sqlite3VdbeGetOp_dummy;
          }
          *(int *)(puVar38 + 8) = (int)plVar29[0x13];
          sqlite3VdbeAddOp1(plVar29,0xf,iVar27);
        }
        sqlite3VdbeAddOp3(plVar29,0x4e,iVar34 + 1,iVar27 + 1,*(short *)(puVar28 + 7) + -1);
        if ((*(byte *)(puVar28 + 6) & 0x60) != 0) {
          sqlite3ComputeGeneratedColumns(param_1,iVar27 + 1,puVar28);
        }
        if (cVar9 != '\x02') {
          sqlite3TableAffinity(plVar29,puVar28,iVar27 + 1);
        }
        sqlite3CodeRowTrigger
                  (param_1,lVar40,0x7e,0,1,puVar28,
                   iVar27 + (short)~*(ushort *)((long)puVar28 + 0x36),param_5,iVar47);
        sVar68 = *(short *)((long)puVar28 + 0x36);
        if (sVar68 == 0) {
          if (iVar27 != 0) {
            bVar8 = *(byte *)((long)param_1 + 0x1f);
            if (bVar8 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar8 + 1;
              *(int *)((long)param_1 + (ulong)bVar8 * 4 + 200) = iVar27;
            }
          }
        }
        else if ((int)param_1[5] == (int)sVar68 || (int)param_1[5] < (int)sVar68) {
          *(int *)(param_1 + 5) = sVar68 + 1;
          *(int *)((long)param_1 + 0x2c) = iVar27;
        }
      }
      if (cVar9 != '\x02') {
        if (*(char *)((long)puVar28 + 0x3f) == '\x01') {
          sqlite3VdbeAddOp2(plVar29,0x49,0,iVar20);
        }
        if ((int)uVar26 < 0) {
          if ((*(char *)((long)puVar28 + 0x3f) == '\x01') || ((uVar22 >> 7 & 1) != 0)) {
            sqlite3VdbeAddOp2(plVar29,0x49,0,iVar34);
            goto LAB_01094110;
          }
LAB_01093fac:
          sqlite3VdbeAddOp3(plVar29,0x7d,local_70._4_4_,iVar34,uVar21);
          uVar31 = 1;
        }
        else {
          if (bVar18) {
            if (param_3 == 0) {
              if ((**(char **)(piVar62 + (uVar59 & 0xffffffff) * 6 + 2) == 'x') &&
                 (*(char *)((long)puVar28 + 0x3f) != '\x01')) goto LAB_01093fac;
              sqlite3ExprCode(param_1,*(char **)(piVar62 + (uVar59 & 0xffffffff) * 6 + 2),iVar34);
            }
          }
          else {
            sqlite3VdbeAddOp3(plVar29,0x5c,local_134,uVar59,iVar34);
          }
          if (*(char *)((long)puVar28 + 0x3f) == '\x01') {
            sqlite3VdbeAddOp2(plVar29,0x32,iVar34,(int)plVar29[0x13] + 2);
          }
          else {
            iVar27 = sqlite3VdbeAddOp1(plVar29,0x33,iVar34);
            sqlite3VdbeAddOp3(plVar29,0x7d,local_70._4_4_,iVar34,uVar21);
            if (*(char *)(*plVar29 + 99) == '\0') {
              iVar24 = (int)plVar29[0x13] + -1;
              if (-1 < iVar27) {
                iVar24 = iVar27;
              }
              puVar38 = (undefined1 *)(plVar29[0x12] + (long)iVar24 * 0x18);
            }
            else {
              puVar38 = &sqlite3VdbeGetOp_dummy;
            }
            *(int *)(puVar38 + 8) = (int)plVar29[0x13];
          }
          sqlite3VdbeAddOp1(plVar29,0xf,iVar34);
LAB_01094110:
          uVar31 = 0;
        }
        autoIncStep(param_1,uVar21,iVar34);
        if ((*(byte *)(puVar28 + 6) & 0x60) != 0) {
          sqlite3ComputeGeneratedColumns(param_1,iVar34 + 1,puVar28);
        }
        uVar63 = local_70;
        if (*(char *)((long)puVar28 + 0x3f) == '\x01') {
          for (plVar61 = (long *)puVar28[10]; (plVar61 != (long *)0x0 && (*plVar61 != lVar60));
              plVar61 = (long *)plVar61[5]) {
          }
          sqlite3VtabMakeWritable(param_1,puVar28);
          sqlite3VdbeAddOp4(plVar29,10,1,*(short *)((long)puVar28 + 0x36) + 2,iVar20,plVar61,
                            0xfffffff4);
          if (0 < (int)*(uint *)(plVar29 + 0x13)) {
            uVar22 = 2;
            if (param_5 != 0xb) {
              uVar22 = param_5;
            }
            *(short *)(plVar29[0x12] + (ulong)*(uint *)(plVar29 + 0x13) * 0x18 + -0x16) =
                 (short)uVar22;
          }
          plVar61 = param_1;
          if ((long *)param_1[0x14] != (long *)0x0) {
            plVar61 = (long *)param_1[0x14];
          }
          *(undefined1 *)((long)plVar61 + 0x21) = 1;
        }
        else {
          uVar21 = local_70._4_4_;
          local_d8 = (long *)((ulong)local_d8 & 0xffffffff00000000);
          sqlite3GenerateConstraintChecks
                    (param_1,puVar28,piVar64,local_70._4_4_,local_70 & 0xffffffff,iVar20,0,
                     ~uVar26 >> 0x1f,param_5 & 0xff,iVar47,&local_d8,0,param_6);
          sqlite3FkCheck(param_1,puVar28,0,iVar20,0,0);
          if ((int)local_d8 == 0) {
            bVar19 = true;
          }
          else {
            bVar19 = plVar29[0x24] == 0;
          }
          sqlite3CompleteInsertion
                    (param_1,puVar28,uVar21,uVar63 & 0xffffffff,iVar20,piVar64,0,uVar31,bVar19);
        }
      }
      if (local_15c != 0) {
        sqlite3VdbeAddOp2(plVar29,0x54,local_15c,1);
      }
      if (lVar40 != 0) {
        sqlite3CodeRowTrigger
                  (param_1,lVar40,0x7e,0,2,puVar28,
                   iVar34 + (short)~*(ushort *)((long)puVar28 + 0x36),param_5,iVar47);
      }
      sqlite3VdbeResolveLabel(plVar29,iVar47);
      if (bVar18) {
        if (param_3 != 0) {
          sqlite3VdbeGoto(plVar29,iStack_16c);
          if (*(char *)(*plVar29 + 99) == '\0') {
            iVar20 = (int)plVar29[0x13] + -1;
            if (-1 < local_170) {
              iVar20 = local_170;
            }
            puVar38 = (undefined1 *)(plVar29[0x12] + (long)iVar20 * 0x18);
          }
          else {
            puVar38 = &sqlite3VdbeGetOp_dummy;
          }
          *(int *)(puVar38 + 8) = (int)plVar29[0x13];
        }
      }
      else {
        sqlite3VdbeAddOp2(plVar29,5,local_134,iStack_16c);
        if (*(char *)(*plVar29 + 99) == '\0') {
          iVar20 = (int)plVar29[0x13] + -1;
          if (-1 < local_170) {
            iVar20 = local_170;
          }
          puVar38 = (undefined1 *)(plVar29[0x12] + (long)iVar20 * 0x18);
        }
        else {
          puVar38 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar38 + 8) = (int)plVar29[0x13];
        sqlite3VdbeAddOp1(plVar29,0x78,local_134);
      }
      goto LAB_01093034;
    }
    uStack_b8 = 0;
    local_c0 = 0;
    uStack_a8 = 0;
    uStack_b0 = 0;
    uStack_c8 = 0;
    local_d0 = 0;
    local_d8 = param_1;
    if (piVar62 == (int *)0x0) {
      iVar47 = 0;
LAB_01093290:
      bVar18 = true;
      local_154 = 0;
      local_134 = -1;
      goto joined_r0x0109409c;
    }
    iVar47 = *piVar62;
    iVar24 = sqlite3ResolveExprListNames(&local_d8,piVar62);
    if (iVar24 == 0) goto LAB_01093290;
    sqlite3SrcListDelete(lVar60,param_2);
    piVar64 = (int *)0x0;
  }
  exprListDeleteNN(lVar60,piVar62);
LAB_01092ad0:
  if (param_6 != (long *)0x0) {
    upsertDelete(lVar60,param_6);
  }
  if (param_3 != 0) {
    clearSelect(lVar60,param_3,1);
  }
  sqlite3IdListDelete(lVar60,param_4);
  if (piVar64 == (int *)0x0) {
    return;
  }
  if (lVar60 != 0) {
    if (*(long *)(lVar60 + 0x2f8) != 0) {
      measureAllocationSize(lVar60,piVar64);
      return;
    }
    if (piVar64 < *(int **)(lVar60 + 0x1e8)) {
      if (*(int **)(lVar60 + 0x1d8) <= piVar64) {
        *(undefined8 *)piVar64 = *(undefined8 *)(lVar60 + 0x1d0);
        *(int **)(lVar60 + 0x1d0) = piVar64;
        return;
      }
      if (*(int **)(lVar60 + 0x1e0) <= piVar64) {
        *(undefined8 *)piVar64 = *(undefined8 *)(lVar60 + 0x1c0);
        *(int **)(lVar60 + 0x1c0) = piVar64;
        return;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar20 = (*DAT_01118580)(piVar64);
    sqlite3Stat = sqlite3Stat - iVar20;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(piVar64);
  return;
LAB_01092ccc:
  puVar32 = (undefined8 *)puVar32[5];
  if (puVar32 == (undefined8 *)0x0) goto LAB_01092cd4;
  goto LAB_01092c90;
LAB_010931c0:
  uVar37 = uVar37 + 1;
  if (uVar37 == (long)sVar68) goto LAB_010931cc;
  goto LAB_01093184;
}

