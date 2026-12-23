
void sqlite3FkCheck(long *param_1,undefined8 *param_2,int param_3,int param_4,long param_5,
                   int param_6)

{
  ushort *puVar1;
  int iVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  ushort *puVar7;
  uint *puVar8;
  ulong uVar9;
  int iVar10;
  uint uVar11;
  char cVar12;
  byte bVar13;
  ushort uVar14;
  uint uVar15;
  bool bVar16;
  int iVar17;
  undefined8 *puVar18;
  byte *pbVar19;
  ulong uVar20;
  short *psVar21;
  undefined8 *puVar22;
  ulong uVar23;
  undefined4 *puVar24;
  byte *pbVar25;
  long *plVar26;
  long lVar27;
  undefined1 *puVar28;
  uint uVar29;
  long lVar30;
  long lVar31;
  ulong uVar32;
  long lVar33;
  long lVar34;
  long lVar35;
  long lVar36;
  byte *pbVar37;
  ushort *puVar38;
  ulong uVar39;
  ushort *puVar40;
  undefined8 uVar41;
  undefined8 *puVar42;
  long lVar43;
  long *plVar44;
  long lVar45;
  short sVar46;
  short sVar48;
  short sVar49;
  undefined8 uVar47;
  short sVar50;
  short sVar51;
  short sVar53;
  short sVar54;
  undefined8 uVar52;
  short sVar55;
  short sVar56;
  uint5 uVar57;
  short sVar59;
  short sVar60;
  ushort uVar61;
  undefined8 uVar58;
  short sVar62;
  short sVar63;
  short sVar65;
  short sVar66;
  undefined8 uVar64;
  short sVar67;
  undefined4 local_84;
  undefined8 *local_80;
  long local_78;
  
  lVar43 = *param_1;
  if ((*(byte *)(lVar43 + 0x31) >> 6 & 1) == 0) {
    return;
  }
  if (*(char *)((long)param_2 + 0x3f) != '\0') {
    return;
  }
  lVar30 = param_2[0xc];
  if (lVar30 == 0) {
    uVar23 = 0xffff8000;
  }
  else {
    uVar23 = 0xffffffff;
    plVar44 = (long *)(*(long *)(lVar43 + 0x20) + 0x18);
    do {
      lVar33 = *plVar44;
      uVar23 = (ulong)((int)uVar23 + 1);
      plVar44 = plVar44 + 4;
    } while (lVar33 != lVar30);
  }
  plVar44 = (long *)param_2[9];
  cVar12 = *(char *)((long)param_1 + 199);
  if (plVar44 != (long *)0x0) {
    lVar30 = (long)(int)uVar23;
    uVar41 = *(undefined8 *)
              (*(long *)(lVar43 + 0x20) + (-(uVar23 >> 0x1f) & 0xffffffe000000000 | uVar23 << 5));
    do {
      local_80 = (undefined8 *)0x0;
      local_78 = 0;
      if (param_5 != 0) {
        pbVar25 = (byte *)*param_2;
        pbVar19 = (byte *)plVar44[2];
        if (pbVar25 == (byte *)0x0) {
          if (pbVar19 == (byte *)0x0) goto LAB_010d8650;
        }
        else if (pbVar19 != (byte *)0x0) {
          do {
            bVar13 = *pbVar25;
            if (bVar13 == *pbVar19) {
              if (bVar13 == 0) goto LAB_010d8650;
            }
            else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar19]) break;
            pbVar25 = pbVar25 + 1;
            pbVar19 = pbVar19 + 1;
          } while( true );
        }
        uVar20 = (ulong)*(uint *)(plVar44 + 5);
        if (0 < (int)*(uint *)(plVar44 + 5)) {
          plVar26 = plVar44 + 8;
          do {
            if ((-1 < *(int *)(param_5 + (long)(int)*plVar26 * 4)) ||
               ((param_6 != 0 && ((int)*plVar26 == (int)*(short *)((long)param_2 + 0x34)))))
            goto LAB_010d8650;
            uVar20 = uVar20 - 1;
            plVar26 = plVar26 + 2;
          } while (uVar20 != 0);
        }
        goto LAB_010d85c0;
      }
LAB_010d8650:
      if (*(char *)((long)param_1 + 199) == '\0') {
        puVar18 = (undefined8 *)sqlite3LocateTable(param_1,0,plVar44[2],uVar41);
        if (puVar18 != (undefined8 *)0x0) goto LAB_010d8690;
LAB_010d86ac:
        if (cVar12 == '\0') {
          return;
        }
        if (*(char *)(lVar43 + 99) != '\0') {
          return;
        }
        if (puVar18 == (undefined8 *)0x0) {
          lVar33 = param_1[2];
          if (lVar33 == 0) {
            if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
              *(undefined1 *)((long)param_1 + 0x23) = 1;
            }
            lVar33 = sqlite3VdbeCreate(param_1);
          }
          iVar17 = *(int *)(lVar33 + 0x98);
          if (0 < (int)plVar44[5]) {
            lVar45 = 0;
            iVar17 = iVar17 + (int)plVar44[5] + 1;
            do {
              uVar29 = *(uint *)(plVar44 + lVar45 * 2 + 8);
              uVar20 = (ulong)uVar29;
              uVar14 = (ushort)uVar29;
              uVar61 = uVar14;
              if (((uVar29 >> 0xf & 1) == 0) &&
                 (lVar27 = *plVar44, (*(uint *)(lVar27 + 0x30) >> 5 & 1) != 0)) {
                lVar31 = *(long *)(lVar27 + 8);
                uVar32 = uVar20 & 0x7fff;
                if ((uVar29 & 0xffff) == 0) {
                  uVar61 = 0;
                }
                else {
                  if ((uint)uVar32 < 5) {
                    lVar34 = 0;
                    uVar61 = 0;
                  }
                  else {
                    if ((uint)uVar32 < 0x11) {
                      lVar34 = 0;
                      uVar61 = 0;
                    }
                    else {
                      uVar47 = 0;
                      uVar52 = 0;
                      uVar58 = 0;
                      uVar64 = 0;
                      puVar38 = (ushort *)(lVar31 + 0x8e);
                      uVar39 = uVar20 & 0x7fff;
                      uVar9 = 0x10;
                      if ((uVar29 & 0xf) != 0) {
                        uVar9 = uVar20 & 0xf;
                      }
                      lVar34 = uVar32 - uVar9;
                      do {
                        uVar39 = uVar39 - 0x10;
                        uVar61 = *puVar38;
                        puVar3 = puVar38 + 8;
                        puVar40 = puVar38 + 0x10;
                        puVar4 = puVar38 + 0x18;
                        puVar1 = puVar38 + 0x20;
                        puVar5 = puVar38 + 0x28;
                        puVar6 = puVar38 + 0x30;
                        puVar7 = puVar38 + 0x38;
                        sVar46 = (ushort)(~(byte)(puVar38[-0x40] >> 5) & 1) + (short)uVar47;
                        sVar48 = (ushort)(~((byte)puVar38[-0x38] >> 5) & 1) +
                                 (short)((ulong)uVar47 >> 0x10);
                        sVar49 = (ushort)(~((byte)puVar38[-0x30] >> 5) & 1) +
                                 (short)((ulong)uVar47 >> 0x20);
                        sVar50 = (ushort)(~(byte)(puVar38[-0x28] >> 5) & 1) +
                                 (short)((ulong)uVar47 >> 0x30);
                        uVar47 = CONCAT26(sVar50,CONCAT24(sVar49,CONCAT22(sVar48,sVar46)));
                        sVar51 = (ushort)(~(byte)(puVar38[-0x20] >> 5) & 1) + (short)uVar52;
                        sVar53 = (ushort)(~((byte)puVar38[-0x18] >> 5) & 1) +
                                 (short)((ulong)uVar52 >> 0x10);
                        sVar54 = (ushort)(~((byte)puVar38[-0x10] >> 5) & 1) +
                                 (short)((ulong)uVar52 >> 0x20);
                        sVar55 = (ushort)(~((byte)puVar38[-8] >> 5) & 1) +
                                 (short)((ulong)uVar52 >> 0x30);
                        uVar52 = CONCAT26(sVar55,CONCAT24(sVar54,CONCAT22(sVar53,sVar51)));
                        puVar38 = puVar38 + 0x80;
                        sVar56 = (ushort)(~(byte)(uVar61 >> 5) & 1) + (short)uVar58;
                        sVar59 = (ushort)(~(byte)(*puVar3 >> 5) & 1) +
                                 (short)((ulong)uVar58 >> 0x10);
                        sVar60 = (ushort)(~(byte)(*puVar40 >> 5) & 1) +
                                 (short)((ulong)uVar58 >> 0x20);
                        sVar62 = (ushort)(~(byte)(*puVar4 >> 5) & 1) +
                                 (short)((ulong)uVar58 >> 0x30);
                        uVar58 = CONCAT26(sVar62,CONCAT24(sVar60,CONCAT22(sVar59,sVar56)));
                        sVar63 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar64;
                        sVar65 = (ushort)(~(byte)(*puVar5 >> 5) & 1) +
                                 (short)((ulong)uVar64 >> 0x10);
                        sVar66 = (ushort)(~(byte)(*puVar6 >> 5) & 1) +
                                 (short)((ulong)uVar64 >> 0x20);
                        sVar67 = (ushort)(~(byte)(*puVar7 >> 5) & 1) +
                                 (short)((ulong)uVar64 >> 0x30);
                        uVar64 = CONCAT26(sVar67,CONCAT24(sVar66,CONCAT22(sVar65,sVar63)));
                      } while (uVar9 != uVar39);
                      uVar61 = sVar56 + sVar46 + sVar59 + sVar48 + sVar60 + sVar49 + sVar62 + sVar50
                               + sVar63 + sVar51 + sVar65 + sVar53 + sVar66 + sVar54 +
                               sVar67 + sVar55;
                      if (uVar9 < 5) goto LAB_010d88e0;
                    }
                    uVar39 = (ulong)uVar61;
                    uVar9 = 4;
                    if ((uVar29 & 3) != 0) {
                      uVar9 = uVar20 & 3;
                    }
                    lVar35 = lVar34 * 0x10;
                    lVar36 = uVar9 + lVar34;
                    lVar34 = uVar32 - uVar9;
                    lVar36 = lVar36 - uVar32;
                    puVar38 = (ushort *)(lVar31 + lVar35 + 0x2e);
                    do {
                      puVar1 = puVar38 + -0x10;
                      puVar40 = puVar38 + -8;
                      lVar36 = lVar36 + 4;
                      puVar3 = puVar38 + 8;
                      uVar61 = *puVar38;
                      puVar38 = puVar38 + 0x20;
                      uVar57 = CONCAT14(~(byte)(uVar61 >> 5),
                                        (uint)(CONCAT12(~(byte)(*puVar40 >> 5),
                                                        (ushort)(~(byte)(*puVar1 >> 5) & 1)) &
                                              0x1ffff)) & 0x1ffffffff;
                      sVar46 = (short)uVar57 + (short)uVar39;
                      sVar48 = (short)(uVar57 >> 0x10) + (short)(uVar39 >> 0x10);
                      sVar49 = (ushort)(byte)(uVar57 >> 0x20) + (short)(uVar39 >> 0x20);
                      sVar50 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)(uVar39 >> 0x30);
                      uVar39 = CONCAT26(sVar50,CONCAT24(sVar49,CONCAT22(sVar48,sVar46)));
                    } while (lVar36 != 0);
                    uVar61 = sVar46 + sVar48 + sVar49 + sVar50;
                  }
LAB_010d88e0:
                  lVar35 = uVar32 - lVar34;
                  puVar38 = (ushort *)(lVar31 + lVar34 * 0x10 + 0xe);
                  do {
                    lVar35 = lVar35 + -1;
                    uVar61 = ((*puVar38 >> 5 ^ 0xffff) & 1) + uVar61;
                    puVar38 = puVar38 + 8;
                  } while (lVar35 != 0);
                }
                if ((*(ushort *)(lVar31 + uVar32 * 0x10 + 0xe) >> 5 & 1) != 0) {
                  uVar61 = (uVar14 - uVar61) + *(short *)(lVar27 + 0x38);
                }
              }
              iVar10 = *(int *)(lVar33 + 0x98);
              iVar2 = param_3 + 1 + (int)(short)uVar61;
              if (iVar10 < *(int *)(lVar33 + 0x9c)) {
                puVar24 = (undefined4 *)(*(long *)(lVar33 + 0x90) + (long)iVar10 * 0x18);
                *(int *)(lVar33 + 0x98) = iVar10 + 1;
                *puVar24 = 0x32;
                puVar24[1] = iVar2;
                puVar24[2] = iVar17;
                puVar24[3] = 0;
                *(undefined8 *)(puVar24 + 4) = 0;
              }
              else {
                growOp3(lVar33,0x32,iVar2,iVar17,0);
              }
              lVar45 = lVar45 + 1;
            } while (lVar45 < (int)plVar44[5]);
            iVar17 = *(int *)(lVar33 + 0x98);
          }
          bVar13 = *(byte *)((long)plVar44 + 0x2c);
          if (iVar17 < *(int *)(lVar33 + 0x9c)) {
            puVar24 = (undefined4 *)(*(long *)(lVar33 + 0x90) + (long)iVar17 * 0x18);
            *(int *)(lVar33 + 0x98) = iVar17 + 1;
            *puVar24 = 0x9c;
            puVar24[1] = (uint)bVar13;
            *(undefined8 *)(puVar24 + 2) = 0xffffffff;
            *(undefined8 *)(puVar24 + 4) = 0;
          }
          else {
            growOp3(lVar33,0x9c,bVar13,0xffffffff,0);
          }
        }
      }
      else {
        puVar18 = (undefined8 *)sqlite3FindTable(lVar43,plVar44[2],uVar41);
        if (puVar18 == (undefined8 *)0x0) goto LAB_010d86ac;
LAB_010d8690:
        iVar17 = sqlite3FkLocateIndex(param_1,puVar18,plVar44,&local_78,&local_80);
        lVar33 = local_78;
        puVar22 = local_80;
        if (iVar17 != 0) goto LAB_010d86ac;
        puVar42 = local_80;
        if (local_80 == (undefined8 *)0x0) {
          puVar42 = (undefined8 *)&local_84;
          local_84 = (int)plVar44[8];
        }
        if ((int)plVar44[5] < 1) {
          bVar16 = false;
        }
        else {
          lVar27 = 0;
          lVar45 = 0;
          bVar16 = false;
          do {
            if (*(int *)((long)puVar42 + lVar45 * 4) == (int)*(short *)((long)param_2 + 0x34)) {
              *(undefined4 *)((long)puVar42 + lVar45 * 4) = 0xffffffff;
            }
            if (*(long *)(lVar43 + 0x1f0) != 0) {
              psVar21 = (short *)((long)puVar18 + 0x34);
              if (lVar33 != 0) {
                psVar21 = (short *)(*(long *)(lVar33 + 8) + lVar27);
              }
              iVar17 = sqlite3AuthReadCol(param_1,*puVar18,
                                          *(undefined8 *)(puVar18[1] + (long)*psVar21 * 0x10),lVar30
                                         );
              bVar16 = iVar17 == 2;
            }
            lVar45 = lVar45 + 1;
            lVar27 = lVar27 + 2;
          } while (lVar45 < (int)plVar44[5]);
        }
        if (((int)uVar23 != 1) &&
           (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + lVar30 * 0x20 + 8) + 0x11) != '\0')) {
          lockTable(param_1,lVar30,*(undefined4 *)(puVar18 + 5),0,*puVar18);
        }
        *(int *)((long)param_1 + 0x34) = *(int *)((long)param_1 + 0x34) + 1;
        if (param_3 != 0) {
          fkLookupParent(param_1,lVar30,puVar18,local_78,plVar44,puVar42,param_3,0xffffffff,bVar16);
        }
        if (param_4 != 0) {
          plVar26 = param_1;
          if ((long *)param_1[0x14] != (long *)0x0) {
            plVar26 = (long *)param_1[0x14];
          }
          if (((long *)plVar26[0x2e] == (long *)0x0) ||
             (((lVar33 = *(long *)plVar26[0x2e], lVar33 != plVar44[6] ||
               (*(char *)((long)plVar44 + 0x2d) != '\b')) &&
              ((lVar33 != plVar44[7] || (*(char *)((long)plVar44 + 0x2e) != '\b')))))) {
            fkLookupParent(param_1,lVar30,puVar18,local_78,plVar44,puVar42,param_4,1,bVar16);
          }
        }
        if (puVar22 != (undefined8 *)0x0) {
          if (*(long *)(lVar43 + 0x2f8) == 0) {
            if (puVar22 < *(undefined8 **)(lVar43 + 0x1e8)) {
              if (puVar22 < *(undefined8 **)(lVar43 + 0x1d8)) {
                if (puVar22 < *(undefined8 **)(lVar43 + 0x1e0)) goto LAB_010d8b68;
                *puVar22 = *(undefined8 *)(lVar43 + 0x1c0);
                *(undefined8 **)(lVar43 + 0x1c0) = puVar22;
              }
              else {
                *puVar22 = *(undefined8 *)(lVar43 + 0x1d0);
                *(undefined8 **)(lVar43 + 0x1d0) = puVar22;
              }
            }
            else {
LAB_010d8b68:
              if (sqlite3Config != 0) {
                iVar17 = (*DAT_01118580)(puVar22);
                sqlite3Stat = sqlite3Stat - iVar17;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar22);
            }
          }
          else {
            measureAllocationSize(lVar43);
          }
        }
      }
LAB_010d85c0:
      plVar44 = (long *)plVar44[1];
    } while (plVar44 != (long *)0x0);
    lVar30 = param_2[0xc];
  }
  pbVar25 = (byte *)*param_2;
  puVar8 = (uint *)(lVar30 + 0x50);
  if (*(long *)(lVar30 + 0x60) == 0) {
    uVar29 = *(uint *)(lVar30 + 0x54);
  }
  else {
    bVar13 = *pbVar25;
    if (bVar13 == 0) {
      uVar29 = 0;
    }
    else {
      uVar29 = 0;
      pbVar19 = pbVar25;
      do {
        pbVar19 = pbVar19 + 1;
        uVar23 = (ulong)bVar13;
        bVar13 = *pbVar19;
        uVar29 = (uVar29 + (byte)sqlite3UpperToLower[uVar23]) * -0x61c8864f;
      } while (bVar13 != 0);
    }
    uVar11 = *puVar8;
    uVar15 = 0;
    if (uVar11 != 0) {
      uVar15 = uVar29 / uVar11;
    }
    puVar8 = (uint *)(*(long *)(lVar30 + 0x60) + (ulong)(uVar29 - uVar15 * uVar11) * 0x10);
    uVar29 = *puVar8;
  }
  if (uVar29 != 0) {
    puVar28 = (undefined1 *)(puVar8 + 2);
LAB_010d8f50:
    puVar28 = *(undefined1 **)puVar28;
    uVar29 = uVar29 - 1;
    pbVar19 = *(byte **)((long)puVar28 + 0x18);
    pbVar37 = pbVar25;
    do {
      bVar13 = *pbVar19;
      if (bVar13 == *pbVar37) {
        if (bVar13 == 0) goto LAB_010d8c3c;
      }
      else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar37]) goto LAB_010d8f94;
      pbVar19 = pbVar19 + 1;
      pbVar37 = pbVar37 + 1;
    } while( true );
  }
  puVar28 = findElementWithHash_nullElement;
LAB_010d8c3c:
  plVar44 = *(long **)((long)puVar28 + 0x10);
  if (plVar44 != (long *)0x0) {
    do {
      local_80 = (undefined8 *)0x0;
      local_78 = 0;
      if (param_5 == 0) {
LAB_010d8d24:
        if ((((*(char *)((long)plVar44 + 0x2c) != '\0') ||
             ((*(byte *)(lVar43 + 0x32) >> 3 & 1) != 0)) || (param_1[0x14] != 0)) ||
           ((char)param_1[4] != '\0')) {
          iVar17 = sqlite3FkLocateIndex(param_1,param_2,plVar44,&local_78,&local_80);
          if (iVar17 == 0) {
            puVar18 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x78);
            if (puVar18 != (undefined8 *)0x0) {
              *puVar18 = 0x100000001;
              puVar18[2] = 0;
              puVar18[1] = 0;
              puVar18[4] = 0;
              puVar18[3] = 0;
              puVar18[8] = 0;
              puVar18[7] = 0;
              puVar18[10] = 0;
              puVar18[9] = 0;
              puVar18[0xc] = 0;
              puVar18[0xb] = 0;
              puVar18[0xe] = 0;
              puVar18[0xd] = 0;
              puVar18[6] = 0;
              puVar18[5] = 0;
              puVar18[2] = 0;
              puVar18[3] = 0;
              puVar22 = (undefined8 *)*plVar44;
              puVar18[5] = puVar22;
              puVar18[3] = *puVar22;
              *(int *)((long)puVar22 + 0x2c) = *(int *)((long)puVar22 + 0x2c) + 1;
              iVar17 = *(int *)((long)param_1 + 0x34);
              *(int *)((long)param_1 + 0x34) = iVar17 + 1;
              *(int *)(puVar18 + 9) = iVar17;
              if (param_4 != 0) {
                fkScanChildren(param_1,puVar18,param_2,local_78,plVar44,local_80,param_4,0xffffffff)
                ;
              }
              if (param_3 != 0) {
                bVar13 = *(byte *)((long)plVar44 + (ulong)(param_5 != 0) + 0x2d);
                fkScanChildren(param_1,puVar18,param_2,local_78,plVar44,local_80,param_3,1);
                if ((*(char *)((long)plVar44 + 0x2c) == '\0') && ((bVar13 & 0xfd) != 8)) {
                  plVar26 = param_1;
                  if ((long *)param_1[0x14] != (long *)0x0) {
                    plVar26 = (long *)param_1[0x14];
                  }
                  *(undefined1 *)((long)plVar26 + 0x21) = 1;
                }
              }
              puVar18[3] = 0;
              sqlite3SrcListDelete(lVar43,puVar18);
            }
            puVar18 = local_80;
            if (local_80 != (undefined8 *)0x0) {
              if (lVar43 == 0) {
LAB_010d8eb4:
                if (sqlite3Config != 0) {
                  iVar17 = (*DAT_01118580)(local_80);
                  sqlite3Stat = sqlite3Stat - iVar17;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar18);
              }
              else if (*(long *)(lVar43 + 0x2f8) == 0) {
                if (*(undefined8 **)(lVar43 + 0x1e8) <= local_80) goto LAB_010d8eb4;
                if (local_80 < *(undefined8 **)(lVar43 + 0x1d8)) {
                  if (local_80 < *(undefined8 **)(lVar43 + 0x1e0)) goto LAB_010d8eb4;
                  *local_80 = *(undefined8 *)(lVar43 + 0x1c0);
                  *(undefined8 **)(lVar43 + 0x1c0) = local_80;
                }
                else {
                  *local_80 = *(undefined8 *)(lVar43 + 0x1d0);
                  *(undefined8 **)(lVar43 + 0x1d0) = local_80;
                }
              }
              else {
                measureAllocationSize(lVar43,local_80);
              }
            }
          }
          else {
            if (cVar12 == '\0') {
              return;
            }
            if (*(char *)(lVar43 + 99) != '\0') {
              return;
            }
          }
        }
      }
      else if (0 < (int)*(uint *)(plVar44 + 5)) {
        uVar23 = 0;
        do {
          if (0 < *(short *)((long)param_2 + 0x36)) {
            lVar30 = 0;
            do {
              if ((-1 < *(int *)(param_5 + lVar30 * 4)) ||
                 ((param_6 != 0 && (lVar30 == *(short *)((long)param_2 + 0x34))))) {
                puVar18 = (undefined8 *)(param_2[1] + lVar30 * 0x10);
                if ((byte *)plVar44[uVar23 * 2 + 9] != (byte *)0x0) {
                  pbVar25 = (byte *)*puVar18;
                  pbVar19 = (byte *)plVar44[uVar23 * 2 + 9];
                  do {
                    bVar13 = *pbVar25;
                    if (bVar13 == *pbVar19) {
                      if (bVar13 == 0) goto LAB_010d8d24;
                    }
                    else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar19])
                    goto LAB_010d8ca8;
                    pbVar25 = pbVar25 + 1;
                    pbVar19 = pbVar19 + 1;
                  } while( true );
                }
                if ((*(ushort *)((long)puVar18 + 0xe) & 1) != 0) goto LAB_010d8d24;
              }
LAB_010d8ca8:
              lVar30 = lVar30 + 1;
            } while (lVar30 != *(short *)((long)param_2 + 0x36));
          }
          uVar23 = uVar23 + 1;
        } while (uVar23 != *(uint *)(plVar44 + 5));
      }
      plVar44 = (long *)plVar44[3];
    } while (plVar44 != (long *)0x0);
  }
  return;
LAB_010d8f94:
  if (uVar29 == 0) goto code_r0x010d8f98;
  goto LAB_010d8f50;
code_r0x010d8f98:
  puVar28 = findElementWithHash_nullElement;
  goto LAB_010d8c3c;
}

