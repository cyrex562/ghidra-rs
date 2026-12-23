
/* WARNING: Type propagation algorithm not settling */

void sqlite3Pragma(long *param_1,long *param_2,long *param_3,undefined8 *param_4,int param_5)

{
  uint uVar1;
  int iVar2;
  long *plVar3;
  code *pcVar4;
  ushort uVar5;
  short sVar6;
  undefined1 uVar7;
  int iVar8;
  byte bVar9;
  char cVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  long lVar25;
  ____u8 dest;
  c_char *dest_00;
  undefined8 uVar26;
  usize uVar27;
  uint *puVar28;
  char *pcVar29;
  undefined8 uVar30;
  char *pcVar31;
  undefined8 *puVar32;
  undefined8 uVar33;
  undefined4 uVar34;
  long *plVar35;
  byte *pbVar36;
  undefined **ppuVar37;
  long lVar38;
  undefined8 *puVar39;
  undefined8 *puVar40;
  short *psVar41;
  int *piVar42;
  byte *pbVar43;
  long *plVar44;
  char *pcVar45;
  undefined4 *puVar46;
  undefined1 *puVar47;
  ulong uVar48;
  char *pcVar49;
  undefined8 *puVar50;
  byte bVar51;
  undefined8 *puVar52;
  uint *puVar53;
  uint uVar54;
  long *plVar55;
  long lVar56;
  long *plVar57;
  ulong uVar58;
  long *plVar59;
  long lVar60;
  ulong uVar61;
  ____const_u8 puVar62;
  ulong in_stack_fffffffffffffe90;
  undefined8 in_stack_fffffffffffffe98;
  undefined4 uVar63;
  byte *local_f0;
  uint local_d8;
  int local_d4;
  long *local_d0;
  long local_c8;
  ____u8 puStack_c0;
  c_char *local_b8;
  undefined8 uStack_b0;
  undefined8 local_98;
  
  plVar57 = (long *)param_1[2];
  plVar35 = (long *)*param_1;
  if (plVar57 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)((long)plVar35 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar57 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar57 == (long *)0x0) {
      return;
    }
  }
  *(ushort *)((long)plVar57 + 0xce) = *(ushort *)((long)plVar57 + 0xce) | 0x20;
  *(undefined4 *)(param_1 + 7) = 2;
  lVar25 = *param_1;
  if ((int)param_3[1] == 0) {
    uVar11 = (uint)*(byte *)(lVar25 + 0xc4);
    plVar44 = param_2;
  }
  else {
    if (*(char *)(lVar25 + 0xc5) != '\0') {
      sqlite3ErrorMsg(param_1,"corrupt database");
      return;
    }
    uVar11 = sqlite3FindDb(lVar25,param_2);
    plVar44 = param_3;
    if ((int)uVar11 < 0) {
      sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
      return;
    }
  }
  lVar25 = plVar35[4];
  if (uVar11 == 1) {
    iVar12 = sqlite3OpenTempDatabase(param_1);
    if (plVar44 == (long *)0x0) {
      return;
    }
    if (iVar12 != 0) {
      return;
    }
  }
  else if (plVar44 == (long *)0x0) {
    return;
  }
  puVar62 = (____const_u8)*plVar44;
  if (puVar62 == (____const_u8)0x0) {
    return;
  }
  uVar58 = (ulong)*(uint *)(plVar44 + 1);
  dest = (____u8)sqlite3DbMallocRawNN(plVar35,uVar58 + 1);
  if (dest == (____u8)0x0) {
    return;
  }
  uVar61 = (ulong)uVar11;
  memcpyFast(dest,puVar62,uVar58);
  dest[uVar58] = 0;
  bVar51 = *dest;
  if ((char)sqlite3CtypeMap[bVar51] < '\0') {
    uVar58 = 0;
    bVar9 = 0x5d;
    if (bVar51 != 0x5b) {
      bVar9 = bVar51;
    }
    uVar48 = 1;
    do {
      bVar51 = dest[(int)uVar48];
      if (dest[(int)uVar48] == bVar9) {
        uVar48 = (long)(int)uVar48 + 1;
        bVar51 = bVar9;
        if (dest[uVar48] != bVar9) goto code_r0x01095b8c;
      }
      dest[uVar58] = bVar51;
      uVar58 = uVar58 + 1;
      uVar48 = (ulong)((int)uVar48 + 1);
    } while( true );
  }
LAB_01095b90:
  puVar39 = (undefined8 *)(lVar25 + uVar61 * 0x20);
  if (param_5 == 0) {
    if ((param_4 == (undefined8 *)0x0) ||
       (puVar62 = (____const_u8)*param_4, puVar62 == (____const_u8)0x0)) {
      dest_00 = (c_char *)0x0;
    }
    else {
      uVar58 = (ulong)*(uint *)(param_4 + 1);
      dest_00 = (c_char *)sqlite3DbMallocRawNN(plVar35,uVar58 + 1);
      if (dest_00 != (____u8)0x0) {
        memcpyFast(dest_00,puVar62,uVar58);
        dest_00[uVar58] = 0;
        bVar51 = *dest_00;
        if ((char)sqlite3CtypeMap[bVar51] < '\0') {
          uVar58 = 0;
          bVar9 = 0x5d;
          if (bVar51 != 0x5b) {
            bVar9 = bVar51;
          }
          uVar48 = 1;
          do {
            bVar51 = dest_00[(int)uVar48];
            if (dest_00[(int)uVar48] == bVar9) {
              uVar48 = (long)(int)uVar48 + 1;
              bVar51 = bVar9;
              if (dest_00[uVar48] != bVar9) goto code_r0x01095f2c;
            }
            dest_00[uVar58] = bVar51;
            uVar58 = uVar58 + 1;
            uVar48 = (ulong)((int)uVar48 + 1);
          } while( true );
        }
      }
    }
  }
  else {
    dest_00 = (c_char *)sqlite3MPrintf(plVar35,&DAT_010045eb,param_4);
  }
LAB_01095c44:
  if ((int)param_3[1] == 0) {
    local_f0 = (byte *)0x0;
  }
  else {
    local_f0 = (byte *)*puVar39;
  }
  lVar25 = *param_1;
  if (((*(code **)(lVar25 + 0x1f0) != (code *)0x0) && (*(char *)(lVar25 + 0xc5) == '\0')) &&
     (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar13 = (**(code **)(lVar25 + 0x1f0))
                       (*(undefined8 *)(lVar25 + 0x1f8),0x13,dest,dest_00,local_f0,param_1[0x2a]);
    if (uVar13 == 1) {
      uVar34 = 0x17;
      pcVar29 = "not authorized";
    }
    else {
      if ((uVar13 & 0xfffffffd) == 0) {
        if (uVar13 != 0) goto LAB_010996f0;
        goto LAB_01095c80;
      }
      uVar34 = 1;
      pcVar29 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar29);
    *(undefined4 *)(param_1 + 3) = uVar34;
    goto LAB_010996f0;
  }
LAB_01095c80:
  local_c8 = 0;
  *(undefined4 *)(plVar35 + 0x51) = 0;
  uStack_b0 = 0;
  puStack_c0 = dest;
  local_b8 = dest_00;
  iVar12 = sqlite3_file_control(plVar35,local_f0,0xe,&local_c8);
  if (iVar12 == 0) {
    sqlite3VdbeSetNumCols(plVar57,1);
    if (*(char *)(*plVar57 + 99) == '\0') {
      sqlite3VdbeMemSetStr(plVar57[0x14],local_c8,0xffffffffffffffff,1,0xffffffffffffffff);
    }
    returnSingleText(plVar57,local_c8);
    lVar25 = local_c8;
    if (local_c8 != 0) {
      if (sqlite3Config != 0) {
        iVar12 = (*DAT_01118580)(local_c8);
        sqlite3Stat = sqlite3Stat - iVar12;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar25);
    }
  }
  else {
    if (iVar12 == 0xc) {
      iVar12 = 0;
      iVar14 = 0x41;
      do {
        lVar25 = 0;
        uVar13 = (uint)(iVar12 + iVar14) >> 1;
        lVar38 = (ulong)uVar13 * 0x18;
        ppuVar37 = &aPragmaName + (ulong)uVar13 * 3;
LAB_01095cfc:
        bVar51 = dest[lVar25];
        if (bVar51 == (*ppuVar37)[lVar25]) {
          if (bVar51 != 0) goto LAB_01095cf8;
          bVar51 = (&DAT_01106fc9)[lVar38];
          if ((bVar51 & 1) != 0) {
            iVar12 = sqlite3ReadSchema(param_1);
            if (iVar12 != 0) break;
          }
          if (((bVar51 >> 1 & 1) == 0) && (((bVar51 >> 2 & 1) == 0 || (dest_00 == (c_char *)0x0))))
          {
            setPragmaResultColumnNames(plVar57,ppuVar37);
          }
          switch((&DAT_01106fc8)[lVar38]) {
          case 1:
            if (((dest_00 != (c_char *)0x0) &&
                (iVar12 = sqlite3DecOrHexToI64(dest_00,&local_98), iVar12 == 0)) &&
               (-1 < (long)local_98)) {
              *(uint *)(plVar35 + 0x5b) = (uint)local_98 & 0x7fffffff;
            }
            uVar58 = (ulong)(int)plVar35[0x5b];
            break;
          case 2:
            uVar34 = *(undefined4 *)(&DAT_01106fd0 + lVar38);
            uVar54 = 1 << (ulong)(uVar11 & 0x1f);
            *(uint *)(plVar57 + 0x1a) = *(uint *)(plVar57 + 0x1a) | uVar54;
            if ((uVar11 != 1) &&
               (*(char *)(*(long *)(*(long *)(*plVar57 + 0x20) + uVar61 * 0x20 + 8) + 0x11) != '\0')
               ) {
              *(uint *)((long)plVar57 + 0xd4) = *(uint *)((long)plVar57 + 0xd4) | uVar54;
            }
            if (((dest_00 == (c_char *)0x0) || (uVar13 == 0xd)) || (uVar13 == 0x16)) {
              lVar25 = sqlite3VdbeAddOpList(plVar57,3,sqlite3Pragma_readCookie);
              *(undefined4 *)(lVar25 + 0x24) = uVar34;
              *(uint *)(lVar25 + 4) = uVar11;
              *(uint *)(lVar25 + 0x1c) = uVar11;
              goto LAB_0109720c;
            }
            lVar25 = sqlite3VdbeAddOpList(plVar57,2,&sqlite3Pragma_setCookie);
            local_98 = local_98 & 0xffffffff00000000;
            *(uint *)(lVar25 + 4) = uVar11;
            *(uint *)(lVar25 + 0x1c) = uVar11;
            *(undefined4 *)(lVar25 + 0x20) = uVar34;
            sqlite3GetInt32(dest_00,&local_98);
            *(undefined2 *)(lVar25 + 0x1a) = 1;
            *(uint *)(lVar25 + 0x24) = (uint)local_98;
            goto LAB_010996f0;
          case 3:
            puVar39 = (undefined8 *)puVar39[1];
            if (dest_00 != (c_char *)0x0) {
              iVar12 = getAutoVacuum(dest_00);
              *(char *)((long)plVar35 + 0x66) = (char)iVar12;
              iVar14 = sqlite3BtreeSetAutoVacuum(puVar39,iVar12);
              if ((iVar14 == 0) && (iVar12 - 1U < 2)) {
                lVar25 = plVar57[0x13];
                lVar38 = sqlite3VdbeAddOpList(plVar57,5,sqlite3Pragma_setMeta6);
                *(uint *)(lVar38 + 0x6c) = iVar12 - 1U;
                *(int *)(lVar38 + 0x38) = (int)lVar25 + 4;
                *(uint *)(lVar38 + 4) = uVar11;
                uVar13 = 1 << (ulong)(uVar11 & 0x1f);
                *(uint *)(lVar38 + 0x1c) = uVar11;
                *(uint *)(lVar38 + 100) = uVar11;
                *(uint *)(plVar57 + 0x1a) = *(uint *)(plVar57 + 0x1a) | uVar13;
                if ((uVar11 != 1) &&
                   (*(char *)(*(long *)(*(long *)(*plVar57 + 0x20) + uVar61 * 0x20 + 8) + 0x11) !=
                    '\0')) {
                  *(uint *)((long)plVar57 + 0xd4) = *(uint *)((long)plVar57 + 0xd4) | uVar13;
                }
              }
              goto LAB_010996f8;
            }
            lVar25 = puVar39[1];
            *(undefined8 *)(lVar25 + 8) = *puVar39;
            if (*(char *)(lVar25 + 0x21) == '\0') goto LAB_01097e5c;
            uVar58 = 1;
            if (*(char *)(lVar25 + 0x22) != '\0') {
              uVar58 = 2;
            }
            goto LAB_01097e60;
          case 4:
            if (dest_00 != (c_char *)0x0) {
              uVar58 = *(ulong *)(&DAT_01106fd0 + lVar38) & 0xffffffffffffbfff;
              if (*(char *)((long)plVar35 + 0x61) != '\0') {
                uVar58 = *(ulong *)(&DAT_01106fd0 + lVar38);
              }
              cVar10 = getSafetyLevel(dest_00,1,0);
              if (cVar10 != '\0') {
                plVar35[6] = plVar35[6] | uVar58;
                goto LAB_0109824c;
              }
              plVar35[6] = plVar35[6] & (uVar58 ^ 0xffffffffffffffff);
              if (uVar58 == 0x80000) {
                plVar35[0x5e] = 0;
                goto LAB_0109824c;
              }
              if ((uVar58 & 1) == 0) goto LAB_0109824c;
              pcVar29 = "reset";
              pbVar43 = dest_00;
              goto LAB_01098230;
            }
            setPragmaResultColumnNames(plVar57,ppuVar37);
            uVar58 = (ulong)((*(ulong *)(&DAT_01106fd0 + lVar38) & plVar35[6]) != 0);
            break;
          default:
            if (dest_00 == (c_char *)0x0) {
              uVar58 = (ulong)*(int *)((long)plVar35 + 0x2dc);
            }
            else {
              local_98 = (ulong)local_98._4_4_ << 0x20;
              sqlite3GetInt32(dest_00,&local_98);
              uVar11 = (uint)local_98 & ((int)(uint)local_98 >> 0x1f ^ 0xffffffffU);
              *(undefined4 *)(plVar35 + 0x51) = 0;
              pcVar4 = sqliteDefaultBusyCallback;
              plVar44 = plVar35;
              if ((int)(uint)local_98 < 1) {
                pcVar4 = (code *)0x0;
                plVar44 = (long *)0x0;
              }
              plVar35[0x4f] = (long)pcVar4;
              uVar58 = (ulong)(int)uVar11;
              plVar35[0x50] = (long)plVar44;
              *(uint *)((long)plVar35 + 0x2dc) = uVar11;
            }
            break;
          case 6:
            if (dest_00 != (c_char *)0x0) {
              local_98 = (ulong)local_98._4_4_ << 0x20;
              sqlite3GetInt32(dest_00,&local_98);
              *(uint *)(puVar39[3] + 0x74) = (uint)local_98;
              iVar12 = (uint)local_98;
              goto LAB_010970fc;
            }
            uVar58 = (ulong)*(int *)(puVar39[3] + 0x74);
            goto LAB_01097e60;
          case 7:
            if (dest_00 != (c_char *)0x0) {
              local_98 = CONCAT44(local_98._4_4_,1);
              iVar14 = sqlite3GetInt32(dest_00,&local_98);
              iVar12 = (uint)local_98;
              if (iVar14 != 0) {
                sqlite3BtreeSetSpillSize(puVar39[1],local_98 & 0xffffffff);
              }
              cVar10 = getSafetyLevel(dest_00,1,iVar12 != 0);
              uVar58 = 0;
              if (cVar10 != '\0') {
                uVar58 = 0x20;
              }
              plVar35[6] = plVar35[6] & 0xffffffffffffffdfU | uVar58;
              setAllPagerFlags(plVar35);
              goto LAB_010996f8;
            }
            if ((*(byte *)(plVar35 + 6) >> 5 & 1) == 0) goto LAB_01097b0c;
            iVar12 = sqlite3BtreeSetSpillSize(puVar39[1],0);
            uVar58 = (ulong)iVar12;
            break;
          case 8:
            if (dest_00 != (c_char *)0x0) {
              cVar10 = getSafetyLevel(dest_00,1,0);
              sqlite3RegisterLikeFunctions(plVar35,cVar10 != '\0');
            }
            goto LAB_010996f0;
          case 9:
            *(undefined4 *)(param_1 + 7) = 2;
            plVar44 = (long *)plVar35[0x4d];
            if (plVar44 != (long *)0x0) {
              iVar12 = 0;
              do {
                sqlite3VdbeMultiLoad(plVar57,1,&DAT_01001c1c,iVar12,*(undefined8 *)plVar44[2]);
                plVar44 = (long *)*plVar44;
                iVar12 = iVar12 + 1;
              } while (plVar44 != (long *)0x0);
            }
            goto LAB_010996f8;
          case 10:
            lVar25 = 0;
            *(undefined4 *)(param_1 + 7) = 1;
            do {
              sqlite3VdbeLoadString(plVar57,1,*(undefined8 *)((long)&sqlite3azCompileOpt + lVar25));
              sqlite3VdbeAddOp2(plVar57,0x52,1,1);
              lVar25 = lVar25 + 8;
            } while (lVar25 != 0x128);
LAB_0109720c:
            *(ushort *)((long)plVar57 + 0xce) = *(ushort *)((long)plVar57 + 0xce) & 0xffdf;
            goto LAB_010996f0;
          case 0xc:
            *(undefined4 *)(param_1 + 7) = 3;
            iVar12 = (int)plVar35[5];
            if (0 < iVar12) {
              lVar25 = 0;
              uVar58 = 0;
              do {
                lVar38 = *(long *)(plVar35[4] + lVar25 + 8);
                if (lVar38 != 0) {
                  uVar30 = 0x1007b5b;
                  lVar38 = **(long **)(lVar38 + 8);
                  if (*(char *)(lVar38 + 0x13) == '\0') {
                    uVar30 = *(undefined8 *)(lVar38 + 0xd0);
                  }
                  sqlite3VdbeMultiLoad
                            (plVar57,1,&DAT_0100181d,uVar58 & 0xffffffff,
                             *(undefined8 *)(plVar35[4] + lVar25),uVar30);
                  iVar12 = (int)plVar35[5];
                }
                uVar58 = uVar58 + 1;
                lVar25 = lVar25 + 0x20;
              } while ((long)uVar58 < (long)iVar12);
            }
            goto LAB_010996f8;
          case 0xd:
            uVar13 = 1 << (ulong)(uVar11 & 0x1f);
            *(uint *)(plVar57 + 0x1a) = *(uint *)(plVar57 + 0x1a) | uVar13;
            if ((uVar11 != 1) &&
               (*(char *)(*(long *)(*(long *)(*plVar57 + 0x20) + uVar61 * 0x20 + 8) + 0x11) != '\0')
               ) {
              *(uint *)((long)plVar57 + 0xd4) = *(uint *)((long)plVar57 + 0xd4) | uVar13;
            }
            if (dest_00 == (c_char *)0x0) {
              *(int *)(param_1 + 7) = (int)param_1[7] + 2;
              lVar25 = sqlite3VdbeAddOpList(plVar57,9,sqlite3Pragma_getCacheSize);
              *(undefined4 *)(lVar25 + 0x94) = 0xfffff830;
              *(uint *)(lVar25 + 4) = uVar11;
              *(uint *)(lVar25 + 0x1c) = uVar11;
            }
            else {
              local_98 = (ulong)local_98._4_4_ << 0x20;
              sqlite3GetInt32(dest_00,&local_98);
              iVar12 = 0x7fffffff;
              if ((uint)local_98 != -0x80000000) {
                iVar12 = -(uint)local_98;
              }
              if (-1 < (int)(uint)local_98) {
                iVar12 = (uint)local_98;
              }
              sqlite3BeginWriteOperation(param_1,0,uVar11);
              sqlite3VdbeAddOp3(plVar57,0x62,uVar11,3,iVar12);
              *(int *)(puVar39[3] + 0x74) = iVar12;
LAB_010970fc:
              sqlite3BtreeSetCacheSize(puVar39[1],iVar12);
            }
            goto LAB_010996f0;
          case 0xe:
            if (dest_00 != (c_char *)0x0) {
              if ((*(byte *)((long)plVar35 + 0x2c) >> 6 & 1) != 0) goto LAB_010996f8;
              lVar25 = 0;
              ppuVar37 = &sqlite3Pragma_encnames;
              goto LAB_01096cd0;
            }
            iVar12 = sqlite3ReadSchema(param_1);
            if (iVar12 != 0) goto LAB_010996f0;
            pcVar29 = (&sqlite3Pragma_encnames)[(ulong)*(byte *)(*param_1 + 0x60) * 2];
            goto LAB_0109807c;
          case 0xf:
            iVar14 = (int)param_1[7];
            iVar12 = iVar14 + 6;
            *(int *)(param_1 + 7) = iVar12;
            puVar39 = *(undefined8 **)(*(long *)(plVar35[4] + uVar61 * 0x20 + 0x18) + 0x10);
            if (puVar39 == (undefined8 *)0x0) goto LAB_010996f0;
            goto LAB_01096510;
          case 0x10:
            if ((((dest_00 != (c_char *)0x0) &&
                 (lVar25 = sqlite3FindTable(plVar35,dest_00,local_f0), lVar25 != 0)) &&
                (*(char *)(lVar25 + 0x3f) == '\0')) &&
               (lVar38 = *(long *)(lVar25 + 0x48), lVar38 != 0)) {
              if (*(long *)(lVar25 + 0x60) == 0) {
                iVar12 = -0x8000;
              }
              else {
                iVar12 = -1;
                plVar44 = (long *)(plVar35[4] + 0x18);
                do {
                  lVar60 = *plVar44;
                  iVar12 = iVar12 + 1;
                  plVar44 = plVar44 + 4;
                } while (lVar60 != *(long *)(lVar25 + 0x60));
              }
              *(undefined4 *)(param_1 + 7) = 8;
              sqlite3CodeVerifySchema(param_1,iVar12);
              iVar12 = 0;
              do {
                if (0 < *(int *)(lVar38 + 0x28)) {
                  uVar58 = 0;
                  puVar39 = (undefined8 *)(lVar38 + 0x48);
                  do {
                    pcVar29 = "NO ACTION";
                    if ((byte)(*(char *)(lVar38 + 0x2e) - 7U) < 4) {
                      pcVar29 = (&PTR_s_RESTRICT_01107fe0)[(byte)(*(char *)(lVar38 + 0x2e) - 7)];
                    }
                    pcVar31 = "NO ACTION";
                    if ((byte)(*(char *)(lVar38 + 0x2d) - 7U) < 4) {
                      pcVar31 = (&PTR_s_RESTRICT_01107fe0)[(byte)(*(char *)(lVar38 + 0x2d) - 7)];
                    }
                    sqlite3VdbeMultiLoad
                              (plVar57,1,"iissssss",iVar12,uVar58 & 0xffffffff,
                               *(undefined8 *)(lVar38 + 0x10),
                               *(undefined8 *)
                                (*(long *)(lVar25 + 8) + (long)*(int *)(puVar39 + -1) * 0x10),
                               *puVar39,pcVar29,pcVar31,&DAT_01004a35);
                    uVar58 = uVar58 + 1;
                    puVar39 = puVar39 + 2;
                  } while ((long)uVar58 < (long)*(int *)(lVar38 + 0x28));
                }
                lVar38 = *(long *)(lVar38 + 8);
                iVar12 = iVar12 + 1;
              } while (lVar38 != 0);
            }
            goto LAB_010996f0;
          case 0x11:
            lVar25 = 0;
            uVar11 = *(uint *)((long)plVar35 + 0x2c) >> 5 & 1;
            *(undefined4 *)(param_1 + 7) = 6;
            do {
              for (pcVar29 = (char *)(&sqlite3BuiltinFunctions)[lVar25]; pcVar29 != (char *)0x0;
                  pcVar29 = *(char **)(pcVar29 + 0x40)) {
                pcVar31 = pcVar29;
                do {
                  if (*(long *)(pcVar31 + 0x18) != 0) {
                    uVar13 = *(uint *)(pcVar31 + 4);
                    if ((uVar11 != 0) || ((uVar13 >> 0x12 & 1) == 0)) {
                      pcVar49 = "w";
                      if ((*(long *)(pcVar31 + 0x28) == 0) &&
                         (pcVar49 = "s", *(long *)(pcVar31 + 0x20) != 0)) {
                        pcVar49 = "a";
                      }
                      in_stack_fffffffffffffe90 =
                           CONCAT44((int)(in_stack_fffffffffffffe90 >> 0x20),uVar13) &
                           0xffffffff003c0800 ^ 0x200000;
                      sqlite3VdbeMultiLoad
                                (plVar57,1,"sissii",*(undefined8 *)(pcVar31 + 0x38),1,pcVar49,
                                 *(undefined8 *)(pragmaFunclistLine_azEnc + ((ulong)uVar13 & 3) * 8)
                                 ,(long)*pcVar31,in_stack_fffffffffffffe90);
                    }
                  }
                  pcVar31 = *(char **)(pcVar31 + 0x10);
                } while (pcVar31 != (char *)0x0);
              }
              lVar25 = lVar25 + 1;
            } while (lVar25 != 0x17);
            for (plVar44 = (long *)plVar35[0x4a]; plVar44 != (long *)0x0; plVar44 = (long *)*plVar44
                ) {
              pragmaFunclistLine(plVar57,plVar44[2],0,uVar11);
            }
            goto LAB_010996f8;
          case 0x12:
            if (((dest_00 != (c_char *)0x0) &&
                (iVar12 = sqlite3DecOrHexToI64(dest_00,&local_98), iVar12 == 0)) &&
               (iVar12 = sqlite3_initialize(), 0 < (long)local_98)) {
              uVar58 = DAT_0111a788;
              if (iVar12 != 0) {
                uVar58 = 0xffffffffffffffff;
              }
              if ((uVar58 == 0) || ((long)local_98 < (long)uVar58)) {
                sqlite3_hard_heap_limit64(local_98);
              }
            }
            iVar12 = sqlite3_initialize();
            uVar58 = DAT_0111a788;
            goto LAB_0109707c;
          case 0x13:
            if ((dest_00 == (c_char *)0x0) ||
               (iVar12 = sqlite3GetInt32(dest_00,&local_98), iVar12 == 0)) {
LAB_01097724:
              iVar12 = 0x7fffffff;
            }
            else {
              iVar12 = (uint)local_98;
              if ((int)(uint)local_98 < 1) goto LAB_01097724;
            }
            sqlite3BeginWriteOperation(param_1,0,uVar11);
            sqlite3VdbeAddOp2(plVar57,0x46,iVar12,1);
            iVar14 = sqlite3VdbeAddOp1(plVar57,0x3d,uVar11);
            sqlite3VdbeAddOp1(plVar57,0x52,1);
            sqlite3VdbeAddOp2(plVar57,0x54,1,0xffffffff);
            sqlite3VdbeAddOp2(plVar57,0x31,1,iVar14);
            iVar12 = (int)plVar57[0x13];
            if (*(char *)(*plVar57 + 99) == '\0') {
              iVar15 = iVar12 + -1;
              if (-1 < iVar14) {
                iVar15 = iVar14;
              }
              *(int *)(plVar57[0x12] + (long)iVar15 * 0x18 + 8) = iVar12;
            }
            else {
              DAT_0111a8a0 = iVar12;
            }
            goto LAB_010996f0;
          case 0x14:
            if (dest_00 == (c_char *)0x0) goto LAB_010996f0;
            lVar25 = sqlite3FindIndex(plVar35,dest_00,local_f0);
            if (lVar25 != 0) {
              lVar60 = *(long *)(lVar25 + 0x30);
              goto joined_r0x01097244;
            }
            lVar25 = sqlite3LocateTable(param_1,2,dest_00,local_f0);
            if ((lVar25 == 0) || (-1 < *(char *)(lVar25 + 0x30))) goto LAB_010996f0;
            lVar25 = *(long *)(lVar25 + 0x10);
            goto joined_r0x01097f90;
          case 0x15:
            if (dest_00 != (c_char *)0x0) {
              lVar25 = sqlite3FindTable(plVar35,dest_00,local_f0);
              if (lVar25 != 0) {
                if (*(long *)(lVar25 + 0x60) == 0) {
                  iVar12 = -0x8000;
                }
                else {
                  iVar12 = -1;
                  plVar44 = (long *)(plVar35[4] + 0x18);
                  do {
                    lVar38 = *plVar44;
                    iVar12 = iVar12 + 1;
                    plVar44 = plVar44 + 4;
                  } while (lVar38 != *(long *)(lVar25 + 0x60));
                }
                *(undefined4 *)(param_1 + 7) = 5;
                sqlite3CodeVerifySchema(param_1,iVar12);
                puVar39 = *(undefined8 **)(lVar25 + 0x10);
                if (puVar39 != (undefined8 *)0x0) {
                  iVar12 = 0;
                  do {
                    sqlite3VdbeMultiLoad
                              (plVar57,1,"isisi",iVar12,*puVar39,
                               *(char *)((long)puVar39 + 0x62) != '\0',
                               &DAT_0100bca0 +
                               *(int *)(&DAT_0100bca0 +
                                       ((ulong)*(ushort *)((long)puVar39 + 99) & 3) * 4),
                               puVar39[9] != 0);
                    puVar39 = (undefined8 *)puVar39[5];
                    iVar12 = iVar12 + 1;
                  } while (puVar39 != (undefined8 *)0x0);
                }
              }
            }
            goto LAB_010996f0;
          case 0x16:
            lVar25 = *param_3;
            bVar51 = *dest;
            *(undefined4 *)(param_1 + 7) = 6;
            iVar12 = 100;
            if (lVar25 == 0) {
              uVar11 = 0xffffffff;
            }
            local_98 = CONCAT44(local_98._4_4_,100);
            if (dest_00 == (c_char *)0x0) {
              puVar39 = (undefined8 *)0x0;
            }
            else {
              iVar12 = sqlite3GetInt32(dest_00,&local_98);
              if (iVar12 == 0) {
                if ((int)uVar11 < 0) {
                  uVar30 = 0;
                }
                else {
                  uVar30 = *(undefined8 *)(plVar35[4] + (ulong)uVar11 * 0x20);
                }
                puVar39 = (undefined8 *)sqlite3LocateTable(param_1,0,dest_00,uVar30);
                iVar12 = (uint)local_98;
              }
              else {
                puVar39 = (undefined8 *)0x0;
                iVar12 = 100;
                if (0 < (int)(uint)local_98) {
                  iVar12 = (uint)local_98;
                }
                local_98 = CONCAT44(local_98._4_4_,iVar12);
              }
            }
            sqlite3VdbeAddOp2(plVar57,0x46,iVar12 + -1,1);
            iVar12 = 1;
            if (puVar39 != (undefined8 *)0x0) {
              iVar12 = 2;
            }
            if ((int)plVar35[5] < 1) goto LAB_010995f4;
            uVar58 = 0;
            goto LAB_0109841c;
          case 0x17:
            if (dest_00 == (c_char *)0x0) {
LAB_0109827c:
              if ((int)param_3[1] == 0) {
                uVar11 = 0;
                *(undefined4 *)(param_3 + 1) = 1;
              }
              uVar30 = 0xffffffff;
            }
            else {
              uVar27 = strlen(dest_00);
              uVar13 = (uint)uVar27;
              iVar12 = sqlite3_strnicmp(dest_00,"delete",uVar13 & 0x3fffffff);
              if (iVar12 == 0) {
                uVar30 = 0;
              }
              else {
                iVar12 = sqlite3_strnicmp(dest_00,"persist",uVar13 & 0x3fffffff);
                if (iVar12 == 0) {
                  uVar30 = 1;
                }
                else {
                  iVar12 = sqlite3_strnicmp(dest_00,&DAT_01003215,uVar13 & 0x3fffffff);
                  if (iVar12 == 0) {
                    if ((*(byte *)((long)plVar35 + 0x33) >> 4 & 1) != 0) goto LAB_0109827c;
                    uVar30 = 2;
                  }
                  else {
                    iVar12 = sqlite3_strnicmp(dest_00,"truncate",uVar13 & 0x3fffffff);
                    if (iVar12 == 0) {
                      uVar30 = 3;
                    }
                    else {
                      iVar12 = sqlite3_strnicmp(dest_00,"memory",uVar13 & 0x3fffffff);
                      if (iVar12 == 0) {
                        uVar30 = 4;
                      }
                      else {
                        iVar12 = sqlite3_strnicmp(dest_00,&DAT_01003016,uVar13 & 0x3fffffff);
                        if (iVar12 != 0) goto LAB_0109827c;
                        uVar30 = 5;
                      }
                    }
                  }
                }
              }
            }
            uVar13 = *(uint *)(plVar35 + 5);
            if (0 < (int)uVar13) {
              uVar58 = (ulong)uVar13 + 1;
              lVar25 = (ulong)uVar13 * 0x20 + -0x18;
              do {
                if ((*(long *)(plVar35[4] + lVar25) != 0) &&
                   ((uVar58 - uVar11 == 2 || ((int)param_3[1] == 0)))) {
                  uVar13 = 1 << (ulong)((int)uVar58 - 2U & 0x1f);
                  *(uint *)(plVar57 + 0x1a) = *(uint *)(plVar57 + 0x1a) | uVar13;
                  if ((uVar58 != 3) &&
                     (*(char *)(*(long *)(*(long *)(*plVar57 + 0x20) + lVar25) + 0x11) != '\0')) {
                    *(uint *)((long)plVar57 + 0xd4) = *(uint *)((long)plVar57 + 0xd4) | uVar13;
                  }
                  sqlite3VdbeAddOp3(plVar57,7,uVar58 - 2,1,uVar30);
                }
                uVar58 = uVar58 - 1;
                lVar25 = lVar25 + -0x20;
              } while (1 < uVar58);
            }
            sqlite3VdbeAddOp2(plVar57,0x52,1,1);
            goto LAB_010996f8;
          case 0x18:
            lVar25 = **(long **)(puVar39[1] + 8);
            local_98 = 0xfffffffffffffffe;
            if (dest_00 == (c_char *)0x0) {
              uVar58 = *(ulong *)(lVar25 + 200);
            }
            else {
              sqlite3DecOrHexToI64(dest_00,&local_98);
              uVar58 = local_98;
              if (0x7fffffffffffffff < local_98) {
                uVar58 = 0xffffffffffffffff;
              }
              *(ulong *)(lVar25 + 200) = uVar58;
              if (*(long *)(lVar25 + 0x120) != 0) {
                *(ulong *)(*(long *)(lVar25 + 0x120) + 0x20) = uVar58;
              }
            }
            goto LAB_01097e60;
          case 0x1a:
            iVar12 = getLockingMode(dest_00);
            if (((int)param_3[1] == 0) && (iVar12 == -1)) {
              pcVar31 = (char *)((long)plVar35 + 0x65);
            }
            else {
              uVar7 = (undefined1)iVar12;
              if ((int)param_3[1] == 0) {
                if (2 < (int)*(uint *)(plVar35 + 5)) {
                  lVar25 = (ulong)*(uint *)(plVar35 + 5) - 2;
                  plVar44 = (long *)(plVar35[4] + 0x48);
                  do {
                    if (((-1 < iVar12) &&
                        (lVar38 = **(long **)(*plVar44 + 8), *(char *)(lVar38 + 0x10) == '\0')) &&
                       ((*(long *)(lVar38 + 0x120) == 0 ||
                        (*(char *)(*(long *)(lVar38 + 0x120) + 0x3f) != '\x02')))) {
                      *(undefined1 *)(lVar38 + 8) = uVar7;
                    }
                    lVar25 = lVar25 + -1;
                    plVar44 = plVar44 + 4;
                  } while (lVar25 != 0);
                }
                *(undefined1 *)((long)plVar35 + 0x65) = uVar7;
              }
              lVar25 = **(long **)(puVar39[1] + 8);
              if (((-1 < iVar12) && (*(char *)(lVar25 + 0x10) == '\0')) &&
                 ((*(long *)(lVar25 + 0x120) == 0 ||
                  (*(char *)(*(long *)(lVar25 + 0x120) + 0x3f) != '\x02')))) {
                *(undefined1 *)(lVar25 + 8) = uVar7;
              }
              pcVar31 = (char *)(lVar25 + 8);
            }
            pcVar29 = "exclusive";
            if (*pcVar31 != '\x01') {
              pcVar29 = "normal";
            }
LAB_0109807c:
            returnSingleText(plVar57,pcVar29);
            goto LAB_010996f0;
          case 0x1b:
            local_98 = 0;
            sqlite3CodeVerifySchema(param_1,uVar11);
            iVar12 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar12;
            if ((*dest & 0xdf) == 0x50) {
              sqlite3VdbeAddOp2(plVar57,0xae,uVar11,iVar12);
            }
            else {
              if ((dest_00 == (c_char *)0x0) ||
                 (iVar14 = sqlite3DecOrHexToI64(dest_00,&local_98), iVar14 != 0)) {
                uVar58 = 0;
              }
              else if ((long)local_98 < 0) {
                uVar58 = 0;
              }
              else {
                uVar58 = local_98;
                if (0xfffffffd < local_98) {
                  uVar58 = 0xfffffffe;
                }
              }
              sqlite3VdbeAddOp3(plVar57,0xaf,uVar11,iVar12,uVar58);
            }
            uVar30 = 1;
            goto LAB_010996ec;
          case 0x1c:
            if (dest_00 != (c_char *)0x0) {
              sqlite3DecOrHexToI64(dest_00,&local_98);
              if ((long)local_98 < 0) {
                local_98 = DAT_01118670;
              }
              uVar58 = local_98;
              if ((int)param_3[1] == 0) {
                plVar35[8] = local_98;
              }
              uVar11 = *(uint *)(plVar35 + 5);
              if (0 < (int)uVar11) {
                uVar48 = (ulong)uVar11 + 1;
                lVar25 = (ulong)uVar11 * 0x20 + -0x18;
                do {
                  if ((*(long *)(plVar35[4] + lVar25) != 0) &&
                     ((uVar48 - uVar61 == 2 || ((int)param_3[1] == 0)))) {
                    sqlite3BtreeSetMmapLimit(*(long *)(plVar35[4] + lVar25),uVar58);
                  }
                  uVar48 = uVar48 - 1;
                  lVar25 = lVar25 + -0x20;
                } while (1 < uVar48);
              }
            }
            local_98 = 0xffffffffffffffff;
            iVar12 = sqlite3_file_control(plVar35,local_f0,0x12,&local_98);
            if (iVar12 == 0xc) goto LAB_010996f0;
            if (iVar12 != 0) {
              *(int *)(param_1 + 3) = iVar12;
              *(int *)(param_1 + 6) = (int)param_1[6] + 1;
              goto LAB_010996f0;
            }
            uVar58 = local_98;
            goto LAB_01097e60;
          case 0x1d:
            *(undefined4 *)(param_1 + 7) = 1;
            for (plVar44 = (long *)plVar35[0x44]; plVar44 != (long *)0x0; plVar44 = (long *)*plVar44
                ) {
              sqlite3VdbeMultiLoad(plVar57,1,"s",*(undefined8 *)(plVar44[2] + 8));
            }
            goto LAB_010996f8;
          case 0x1e:
            if (dest_00 == (c_char *)0x0) {
              uVar58 = 0;
            }
            else {
              local_98 = (ulong)local_98._4_4_ << 0x20;
              sqlite3GetInt32(dest_00,&local_98);
              uVar58 = local_98 & 0xffffffff;
              if (((uint)local_98 >> 1 & 1) == 0) goto LAB_010996f0;
            }
            iVar12 = *(int *)((long)param_1 + 0x34);
            *(int *)((long)param_1 + 0x34) = iVar12 + 1;
            uVar13 = uVar11;
            if (local_f0 == (byte *)0x0) {
              uVar13 = (int)plVar35[5] - 1;
            }
            if ((int)uVar11 <= (int)uVar13) {
              local_f0._0_4_ = (uint)uVar58 & 1 | 2;
              do {
                if (uVar61 != 1) {
                  sqlite3CodeVerifySchema(param_1,uVar61 & 0xffffffff);
                  plVar44 = *(long **)(*(long *)(plVar35[4] + uVar61 * 0x20 + 0x18) + 0x10);
                  if (plVar44 != (long *)0x0) {
                    do {
                      puVar39 = (undefined8 *)plVar44[2];
                      if ((*(byte *)((long)puVar39 + 0x31) & 1) != 0) {
                        for (lVar25 = puVar39[2]; lVar25 != 0; lVar25 = *(long *)(lVar25 + 0x28)) {
                          if ((*(ushort *)(lVar25 + 99) >> 7 & 1) == 0) goto LAB_01097d3c;
                        }
                        sVar6 = *(short *)((long)puVar39 + 0x3a) + 0x2e;
                        if (sVar6 != 0) {
                          sqlite3OpenTable(param_1,iVar12,uVar61 & 0xffffffff,puVar39,100);
                          iVar14 = (int)plVar57[0x13];
                          if (iVar14 < *(int *)((long)plVar57 + 0x9c)) {
                            puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar14 * 0x18);
                            *(int *)(plVar57 + 0x13) = iVar14 + 1;
                            *puVar46 = 0x23;
                            puVar46[1] = iVar12;
                            puVar46[2] = (uint)local_f0 + iVar14;
                            puVar46[3] = (int)sVar6;
                            *(undefined8 *)(puVar46 + 4) = 0;
                          }
                          else {
                            growOp3(plVar57,0x23,iVar12);
                          }
                        }
LAB_01097d3c:
                        uVar30 = sqlite3MPrintf(plVar35,"ANALYZE \"%w\".\"%w\"",
                                                *(undefined8 *)(plVar35[4] + uVar61 * 0x20),*puVar39
                                               );
                        if ((uVar58 & 1) == 0) {
                          sqlite3VdbeAddOp4(plVar57,0x92,0,0,0,uVar30,0xfffffff9);
                        }
                        else {
                          if (*(char *)((long)param_1 + 0x1f) == '\0') {
                            iVar14 = (int)param_1[7] + 1;
                            *(int *)(param_1 + 7) = iVar14;
                          }
                          else {
                            bVar51 = *(char *)((long)param_1 + 0x1f) - 1;
                            *(byte *)((long)param_1 + 0x1f) = bVar51;
                            iVar14 = *(int *)((long)param_1 + (ulong)bVar51 * 4 + 200);
                          }
                          sqlite3VdbeAddOp4(plVar57,0x74,0,iVar14,0,uVar30,0xfffffff9);
                          sqlite3VdbeAddOp2(plVar57,0x52,iVar14,1);
                        }
                      }
                      plVar44 = (long *)*plVar44;
                    } while (plVar44 != (long *)0x0);
                  }
                }
                uVar61 = uVar61 + 1;
              } while (uVar61 != uVar13 + 1);
            }
            sqlite3VdbeAddOp0(plVar57,0xa4);
            goto LAB_010996f0;
          case 0x1f:
            lVar25 = puVar39[1];
            if (dest_00 != (c_char *)0x0) {
              local_98 = (ulong)local_98._4_4_ << 0x20;
              sqlite3GetInt32(dest_00,&local_98);
              *(uint *)(plVar35 + 0xe) = (uint)local_98;
              iVar12 = sqlite3BtreeSetPageSize(lVar25,local_98 & 0xffffffff,0,0);
              if (iVar12 == 7) {
                sqlite3OomFault(plVar35);
              }
              goto LAB_010996f8;
            }
            if (lVar25 == 0) goto LAB_01097e5c;
            uVar58 = (long)*(int *)(*(long *)(lVar25 + 8) + 0x34);
            goto LAB_01097e60;
          case 0x20:
            lVar25 = 0;
            do {
              sqlite3VdbeMultiLoad(plVar57,1,"s",*(undefined8 *)((long)&aPragmaName + lVar25));
              lVar25 = lVar25 + 0x18;
            } while (lVar25 != 0x630);
            goto LAB_010996f0;
          case 0x21:
            puVar39 = (undefined8 *)puVar39[1];
            if (dest_00 != (c_char *)0x0) {
              lVar25 = 0;
              goto LAB_01096be4;
            }
            if (puVar39 == (undefined8 *)0x0) goto LAB_01097e5c;
            lVar25 = puVar39[1];
            *(undefined8 *)(lVar25 + 8) = *puVar39;
            uVar58 = (ulong)(*(ushort *)(lVar25 + 0x28) >> 2 & 3);
            goto LAB_01097e60;
          case 0x22:
            sqlite3_db_release_memory(plVar35);
            goto LAB_010996f0;
          case 0x23:
            if ((dest_00 != (c_char *)0x0) &&
               (iVar12 = sqlite3DecOrHexToI64(dest_00,&local_98), iVar12 == 0)) {
              sqlite3_soft_heap_limit64(local_98);
            }
            iVar12 = sqlite3_initialize();
            uVar58 = DAT_0111a780;
LAB_0109707c:
            if (iVar12 != 0) {
              uVar58 = 0xffffffffffffffff;
            }
            goto LAB_01097e60;
          case 0x24:
            if (dest_00 == (c_char *)0x0) {
              uVar58 = (ulong)*(byte *)(puVar39 + 2) - 1;
              goto LAB_01097e60;
            }
            if (*(char *)((long)plVar35 + 0x61) == '\0') {
              pcVar29 = "Safety level may not be changed inside a transaction";
              goto LAB_01098018;
            }
            if (uVar11 != 1) {
              bVar9 = getSafetyLevel(dest_00,0,1);
              bVar51 = bVar9 + 1 & 7;
              if (((bVar9 ^ 0xff) & 7) == 0) {
                bVar51 = 1;
              }
              *(byte *)(puVar39 + 2) = bVar51;
              *(undefined1 *)((long)puVar39 + 0x11) = 1;
              setAllPagerFlags(plVar35);
            }
            goto LAB_010996f8;
          case 0x25:
            if (dest_00 == (c_char *)0x0) goto LAB_010996f0;
            sqlite3CodeVerifyNamedSchema(param_1,local_f0);
            lVar25 = sqlite3LocateTable(param_1,2,dest_00,local_f0);
            if (lVar25 == 0) goto LAB_010996f0;
            for (lVar60 = *(long *)(lVar25 + 0x10);
                (lVar60 != 0 && ((*(ushort *)(lVar60 + 99) & 3) != 2));
                lVar60 = *(long *)(lVar60 + 0x28)) {
            }
            *(undefined4 *)(param_1 + 7) = 7;
            sqlite3ViewGetColumnNames(param_1,lVar25);
            uVar11 = (uint)*(short *)(lVar25 + 0x36);
            if (0 < *(short *)(lVar25 + 0x36)) {
              puVar39 = *(undefined8 **)(lVar25 + 8);
              iVar12 = 0;
              iVar14 = 0;
              uVar13 = uVar11;
              do {
                uVar63 = (undefined4)((ulong)in_stack_fffffffffffffe98 >> 0x20);
                uVar34 = (undefined4)(in_stack_fffffffffffffe90 >> 0x20);
                uVar5 = *(ushort *)((long)puVar39 + 0xe);
                if ((uVar5 & 0x62) == 0) {
                  uVar11 = 0;
                  local_f0._0_4_ = 0;
LAB_01096398:
                  uVar54 = uVar5 & 1;
                  if (((uVar5 & 1) != 0) && (lVar60 != 0)) {
                    if ((int)uVar13 < 1) {
                      uVar54 = 1;
                    }
                    else {
                      uVar54 = uVar13 + 1;
                      uVar58 = 1;
                      psVar41 = *(short **)(lVar60 + 8);
                      do {
                        if (iVar12 == *psVar41) {
                          uVar54 = (uint)uVar58;
                          break;
                        }
                        uVar58 = uVar58 + 1;
                        psVar41 = psVar41 + 1;
                      } while (uVar54 != uVar58);
                    }
                  }
                  uVar5 = *(ushort *)((long)puVar39 + 0xc);
                  if ((((uVar5 == 0) || (*(char *)(lVar25 + 0x3f) != '\0')) ||
                      (piVar42 = *(int **)(lVar25 + 0x50), piVar42 == (int *)0x0)) ||
                     (*piVar42 < (int)(uint)uVar5)) {
                    lVar56 = 0;
                  }
                  else {
                    lVar56 = *(long *)(piVar42 + (ulong)uVar5 * 6 + -4);
                  }
                  uVar30 = *puVar39;
                  pcVar29 = "issisi";
                  if (*(long *)(&DAT_01106fd0 + lVar38) != 0) {
                    pcVar29 = "issisii";
                  }
                  uVar26 = sqlite3ColumnType(puVar39,"");
                  if (uVar11 == 0 && lVar56 != 0) {
                    uVar33 = *(undefined8 *)(lVar56 + 8);
                  }
                  else {
                    uVar33 = 0;
                  }
                  in_stack_fffffffffffffe90 = CONCAT44(uVar34,uVar54);
                  in_stack_fffffffffffffe98 = CONCAT44(uVar63,(uint)local_f0);
                  sqlite3VdbeMultiLoad
                            (plVar57,1,pcVar29,iVar12 - iVar14,uVar30,uVar26,
                             (*(byte *)(puVar39 + 1) & 0xf) != 0,uVar33,in_stack_fffffffffffffe90,
                             in_stack_fffffffffffffe98);
                  uVar11 = (uint)*(ushort *)(lVar25 + 0x36);
                }
                else {
                  if (*(long *)(&DAT_01106fd0 + lVar38) != 0) {
                    if ((uVar5 >> 5 & 1) == 0) {
                      uVar11 = (uVar5 & 0x40) >> 6;
                      local_f0._0_4_ = 3;
                      if ((uVar5 & 0x40) == 0) {
                        local_f0._0_4_ = 1;
                      }
                    }
                    else {
                      local_f0._0_4_ = 2;
                      uVar11 = 1;
                    }
                    goto LAB_01096398;
                  }
                  iVar14 = iVar14 + 1;
                }
                uVar13 = (uint)(short)uVar11;
                iVar12 = iVar12 + 1;
                puVar39 = puVar39 + 2;
                if ((int)uVar13 <= iVar12) break;
              } while( true );
            }
            goto LAB_010996f0;
          case 0x26:
            *(undefined4 *)(param_1 + 7) = 6;
            sqlite3CodeVerifyNamedSchema(param_1,local_f0);
            if ((int)plVar35[5] < 1) goto LAB_010996f8;
            lVar25 = 0;
            goto LAB_010972c0;
          case 0x27:
            if (dest_00 != (c_char *)0x0) {
              changeTempStorage(param_1,dest_00);
              goto LAB_010996f0;
            }
            uVar58 = (ulong)*(byte *)((long)plVar35 + 0x62);
            break;
          case 0x28:
            if (dest_00 == (c_char *)0x0) {
              pcVar29 = sqlite3_temp_directory;
              goto LAB_0109807c;
            }
            if ((*dest_00 == 0) ||
               ((iVar12 = (**(code **)(*plVar35 + 0x38))(*plVar35,dest_00,1,&local_98), iVar12 == 0
                && ((uint)local_98 != 0)))) {
              if (*(byte *)((long)plVar35 + 0x62) < 2) {
                invalidateTempStorage(param_1);
              }
              sqlite3_free(sqlite3_temp_directory);
              if (*dest_00 == 0) {
                sqlite3_temp_directory = (char *)0x0;
              }
              else {
                sqlite3_temp_directory = (char *)sqlite3_mprintf("%s",dest_00);
              }
            }
            else {
              pcVar29 = "not a writable directory";
LAB_01098018:
              sqlite3ErrorMsg(param_1,pcVar29);
            }
            goto LAB_010996f8;
          case 0x29:
            if (((dest_00 != (c_char *)0x0) &&
                (iVar12 = sqlite3DecOrHexToI64(dest_00,&local_98), iVar12 == 0)) &&
               (-1 < (long)local_98)) {
              *(undefined4 *)((long)plVar35 + 0xb4) = 0;
            }
            uVar58 = (ulong)*(int *)((long)plVar35 + 0xb4);
            break;
          case 0x2a:
            if (dest_00 == (c_char *)0x0) {
              if ((code *)plVar35[0x2c] == sqlite3WalDefaultHook) goto LAB_01097a64;
            }
            else {
              local_98 = (ulong)local_98._4_4_ << 0x20;
              sqlite3GetInt32(dest_00,&local_98);
              uVar58 = local_98 & 0xffffffff;
              pcVar4 = sqlite3WalDefaultHook;
              if ((int)(uint)local_98 < 1) {
                pcVar4 = (code *)0x0;
                uVar58 = 0;
              }
              plVar35[0x2c] = (long)pcVar4;
              plVar35[0x2d] = uVar58;
              if (0 < (int)(uint)local_98) {
LAB_01097a64:
                uVar58 = (ulong)(int)plVar35[0x2d];
                break;
              }
            }
LAB_01097b0c:
            uVar58 = 0;
            break;
          case 0x2b:
            uVar13 = 0xc;
            if (*param_3 != 0) {
              uVar13 = uVar11;
            }
            if (dest_00 == (c_char *)0x0) goto LAB_010980f0;
            pbVar36 = (byte *)0x1002ff2;
            pbVar43 = dest_00;
            goto LAB_01095f7c;
          }
          returnSingleInt(plVar57,uVar58);
          goto LAB_010996f8;
        }
        if ((uint)(byte)sqlite3UpperToLower[bVar51] ==
            (uint)(byte)sqlite3UpperToLower[(byte)(*ppuVar37)[lVar25]]) goto LAB_01095cf8;
        iVar15 = uVar13 - 1;
        if (-1 < (int)((uint)(byte)sqlite3UpperToLower[bVar51] -
                      (uint)(byte)sqlite3UpperToLower[(byte)(*ppuVar37)[lVar25]])) {
          iVar12 = uVar13 + 1;
          iVar15 = iVar14;
        }
        iVar14 = iVar15;
      } while (iVar12 <= iVar15);
      goto LAB_010996f0;
    }
    if (local_c8 != 0) {
      sqlite3ErrorMsg(param_1,"%s");
      sqlite3_free(local_c8);
    }
    *(int *)(param_1 + 3) = iVar12;
    *(int *)(param_1 + 6) = (int)param_1[6] + 1;
  }
  goto LAB_010996f8;
code_r0x01095b8c:
  dest[uVar58 & 0xffffffff] = 0;
  goto LAB_01095b90;
code_r0x01095f2c:
  dest_00[uVar58 & 0xffffffff] = 0;
  goto LAB_01095c44;
LAB_01095f7c:
  bVar51 = *pbVar43;
  if (bVar51 == *pbVar36) {
    if (bVar51 == 0) goto code_r0x01095f90;
  }
  else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[*pbVar36]) {
    pcVar29 = "restart";
    pbVar43 = dest_00;
    goto LAB_01097df8;
  }
  pbVar43 = pbVar43 + 1;
  pbVar36 = pbVar36 + 1;
  goto LAB_01095f7c;
code_r0x01095f90:
  uVar30 = 1;
  goto LAB_010980f4;
LAB_01097df8:
  bVar51 = *pbVar43;
  if (bVar51 == *pcVar29) {
    if (bVar51 == 0) goto code_r0x01097e0c;
  }
  else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[(byte)*pcVar29]) {
    pcVar29 = "ftruncate";
    pbVar43 = dest_00;
    goto LAB_010980d4;
  }
  pbVar43 = pbVar43 + 1;
  pcVar29 = pcVar29 + 1;
  goto LAB_01097df8;
code_r0x01097e0c:
  uVar30 = 2;
  goto LAB_010980f4;
LAB_010980d4:
  pcVar29 = pcVar29 + 1;
  bVar51 = *pbVar43;
  if (bVar51 == *pcVar29) {
    if (bVar51 == 0) goto code_r0x010980e8;
  }
  else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[(byte)*pcVar29]) goto LAB_010980f0;
  pbVar43 = pbVar43 + 1;
  goto LAB_010980d4;
code_r0x010980e8:
  uVar30 = 3;
  goto LAB_010980f4;
LAB_010980f0:
  uVar30 = 0;
LAB_010980f4:
  *(undefined4 *)(param_1 + 7) = 3;
  sqlite3VdbeAddOp3(plVar57,6,uVar13,uVar30,1);
  iVar12 = 1;
  uVar30 = 3;
LAB_010996ec:
  sqlite3VdbeAddOp2(plVar57,0x52,iVar12,uVar30);
  goto LAB_010996f0;
LAB_010972c0:
  do {
    if (local_f0 == (byte *)0x0) {
LAB_0109730c:
      lVar38 = *(long *)(plVar35[4] + lVar25 * 0x20 + 0x18);
      iVar12 = *(int *)(lVar38 + 0xc);
      while (iVar12 != 0) {
        iVar12 = iVar12 + -1;
        plVar44 = (long *)(lVar38 + 0x10);
        do {
          plVar44 = (long *)*plVar44;
          if (plVar44 == (long *)0x0) goto LAB_0109743c;
        } while (*(short *)(plVar44[2] + 0x36) != 0);
        plVar44 = (long *)sqlite3MPrintf(plVar35,"SELECT*FROM\"%w\"",*(undefined8 *)plVar44[2]);
        if (plVar44 != (long *)0x0) {
          sqlite3LockAndPrepare(plVar35,plVar44,0xffffffff,0,0,&local_98,0);
          sqlite3_finalize(local_98);
          if (plVar35[0x5f] == 0) {
            if (plVar44 < (long *)plVar35[0x3d]) {
              if (plVar44 < (long *)plVar35[0x3b]) {
                if (plVar44 < (long *)plVar35[0x3c]) goto LAB_010973bc;
                *plVar44 = plVar35[0x38];
                plVar35[0x38] = (long)plVar44;
              }
              else {
                *plVar44 = plVar35[0x3a];
                plVar35[0x3a] = (long)plVar44;
              }
            }
            else {
LAB_010973bc:
              if (sqlite3Config != 0) {
                iVar14 = (*DAT_01118580)(plVar44);
                sqlite3Stat = sqlite3Stat - iVar14;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(plVar44);
            }
          }
          else {
            measureAllocationSize(plVar35,plVar44);
          }
        }
        lVar38 = *(long *)(plVar35[4] + lVar25 * 0x20 + 0x18);
      }
LAB_0109743c:
      plVar44 = *(long **)(lVar38 + 0x10);
      if (plVar44 != (long *)0x0) {
LAB_01097478:
        puVar39 = (undefined8 *)plVar44[2];
        if (dest_00 == (c_char *)0x0) {
LAB_010974c0:
          if (*(char *)((long)puVar39 + 0x3f) == '\x02') {
            pcVar29 = "view";
          }
          else if (*(char *)((long)puVar39 + 0x3f) == '\x01') {
            pcVar29 = "virtual";
          }
          else {
            pcVar29 = "table";
            if ((*(byte *)((long)puVar39 + 0x31) & 0x10) != 0) {
              pcVar29 = "shadow";
            }
          }
          pcVar31 = (char *)*puVar39;
          if ((byte *)pcVar31 != (byte *)0x0) {
            bVar51 = *pcVar31;
            if (bVar51 == 0) {
              pcVar49 = "sqlite_";
              cVar10 = '\0';
            }
            else {
              if ((bVar51 & 0xdf) == 0x53) {
                bVar51 = pcVar31[1];
                if (bVar51 == 0) {
                  pcVar49 = "qlite_";
                  cVar10 = '\0';
                  goto LAB_01097668;
                }
                if ((bVar51 & 0xdf) == 0x51) {
                  bVar51 = pcVar31[2];
                  if (bVar51 == 0) {
                    pcVar49 = "lite_";
                    cVar10 = '\0';
                    goto LAB_01097668;
                  }
                  if ((bVar51 & 0xdf) == 0x4c) {
                    bVar51 = pcVar31[3];
                    if (bVar51 == 0) {
                      pcVar49 = "ite_";
                      cVar10 = '\0';
                      goto LAB_01097668;
                    }
                    if ((bVar51 & 0xdf) == 0x49) {
                      bVar51 = pcVar31[4];
                      if (bVar51 == 0) {
                        pcVar49 = "te_";
                        cVar10 = '\0';
                        goto LAB_01097668;
                      }
                      if ((bVar51 & 0xdf) == 0x54) {
                        bVar51 = pcVar31[5];
                        if (bVar51 == 0) {
                          pcVar49 = "e_";
                          cVar10 = '\0';
                          goto LAB_01097668;
                        }
                        if ((bVar51 & 0xdf) == 0x45) {
                          bVar51 = pcVar31[6];
                          if (bVar51 == 0) {
                            pcVar49 = "_";
                            cVar10 = '\0';
                            goto LAB_01097668;
                          }
                          if (bVar51 == 0x5f) goto LAB_01097678;
                          pcVar45 = sqlite3UpperToLower + bVar51;
                          pcVar49 = "_";
                        }
                        else {
                          pcVar45 = sqlite3UpperToLower + bVar51;
                          pcVar49 = "e_";
                        }
                      }
                      else {
                        pcVar45 = sqlite3UpperToLower + bVar51;
                        pcVar49 = "te_";
                      }
                    }
                    else {
                      pcVar45 = sqlite3UpperToLower + bVar51;
                      pcVar49 = "ite_";
                    }
                  }
                  else {
                    pcVar45 = sqlite3UpperToLower + bVar51;
                    pcVar49 = "lite_";
                  }
                }
                else {
                  pcVar45 = sqlite3UpperToLower + bVar51;
                  pcVar49 = "qlite_";
                }
              }
              else {
                pcVar45 = sqlite3UpperToLower + bVar51;
                pcVar49 = "sqlite_";
              }
              cVar10 = *pcVar45;
            }
LAB_01097668:
            if (cVar10 == sqlite3UpperToLower[(byte)*pcVar49]) {
LAB_01097678:
              lVar38 = 7;
              do {
                bVar51 = pcVar31[lVar38];
                if (bVar51 == "sqlite_master"[lVar38]) {
                  if (bVar51 == 0) goto code_r0x010976a8;
                }
                else if (sqlite3UpperToLower[bVar51] !=
                         sqlite3UpperToLower[(byte)"sqlite_master"[lVar38]]) {
                  lVar38 = 7;
                  goto LAB_010976d0;
                }
                lVar38 = lVar38 + 1;
              } while( true );
            }
          }
          goto LAB_0109744c;
        }
        pbVar43 = (byte *)*puVar39;
        if (pbVar43 != (byte *)0x0) {
          pbVar36 = dest_00;
          do {
            bVar51 = *pbVar36;
            if (bVar51 == *pbVar43) {
              if (bVar51 == 0) goto LAB_010974c0;
            }
            else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[*pbVar43]) break;
            pbVar36 = pbVar36 + 1;
            pbVar43 = pbVar43 + 1;
          } while( true );
        }
        goto LAB_01097470;
      }
    }
    else {
      pbVar43 = *(byte **)(plVar35[4] + lVar25 * 0x20);
      if (pbVar43 != (byte *)0x0) {
        pbVar36 = local_f0;
        do {
          bVar51 = *pbVar36;
          if (bVar51 == *pbVar43) {
            if (bVar51 == 0) goto LAB_0109730c;
          }
          else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[*pbVar43]) break;
          pbVar36 = pbVar36 + 1;
          pbVar43 = pbVar43 + 1;
        } while( true );
      }
    }
LAB_010972b0:
    lVar25 = lVar25 + 1;
  } while (lVar25 < (int)plVar35[5]);
  goto LAB_010996f8;
code_r0x010976a8:
  pcVar31 = "sqlite_schema";
  goto LAB_0109744c;
LAB_010976d0:
  bVar51 = pcVar31[lVar38];
  if (bVar51 == "sqlite_temp_master"[lVar38]) {
    if (bVar51 == 0) goto code_r0x010976e4;
  }
  else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[(byte)"sqlite_temp_master"[lVar38]])
  goto LAB_0109744c;
  lVar38 = lVar38 + 1;
  goto LAB_010976d0;
code_r0x010976e4:
  pcVar31 = "sqlite_temp_schema";
LAB_0109744c:
  in_stack_fffffffffffffe90 =
       CONCAT44((int)(in_stack_fffffffffffffe90 >> 0x20),*(uint *)(puVar39 + 6) >> 0x10) &
       0xffffffff00000001;
  sqlite3VdbeMultiLoad
            (plVar57,1,"sssiii",*(undefined8 *)(plVar35[4] + lVar25 * 0x20),pcVar31,pcVar29,
             (long)*(short *)((long)puVar39 + 0x36),*(uint *)(puVar39 + 6) >> 7 & 1,
             in_stack_fffffffffffffe90);
LAB_01097470:
  plVar44 = (long *)*plVar44;
  if (plVar44 == (long *)0x0) goto LAB_010972b0;
  goto LAB_01097478;
LAB_01096be4:
  bVar51 = dest_00[lVar25];
  if (bVar51 == (&DAT_01001329)[lVar25]) {
    if (bVar51 == 0) goto code_r0x01096bf8;
  }
  else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[(byte)(&DAT_01001329)[lVar25]]) {
    cVar10 = getSafetyLevel(dest_00,1,0);
    uVar11 = 0;
    if (cVar10 != '\0') {
      uVar11 = 4;
    }
    goto LAB_01097e30;
  }
  lVar25 = lVar25 + 1;
  goto LAB_01096be4;
code_r0x01096bf8:
  uVar11 = 8;
LAB_01097e30:
  if (((int)param_3[1] == 0) &&
     (uVar58 = (ulong)*(uint *)(plVar35 + 5), 0 < (int)*(uint *)(plVar35 + 5))) {
    puVar50 = (undefined8 *)(plVar35[4] + 8);
    do {
      puVar52 = (undefined8 *)*puVar50;
      if (puVar52 != (undefined8 *)0x0) {
        lVar25 = puVar52[1];
        *(undefined8 *)(lVar25 + 8) = *puVar52;
        *(ushort *)(lVar25 + 0x28) = *(ushort *)(lVar25 + 0x28) & 0xfff3 | (ushort)uVar11;
      }
      uVar58 = uVar58 - 1;
      puVar50 = puVar50 + 4;
    } while (uVar58 != 0);
  }
  if (puVar39 == (undefined8 *)0x0) {
LAB_01097e5c:
    uVar58 = 0;
  }
  else {
    lVar25 = puVar39[1];
    *(undefined8 *)(lVar25 + 8) = *puVar39;
    *(ushort *)(lVar25 + 0x28) = *(ushort *)(lVar25 + 0x28) & 0xfff3 | (ushort)uVar11;
    uVar58 = (ulong)(uVar11 >> 2);
  }
LAB_01097e60:
  returnSingleInt(plVar57,uVar58);
  goto LAB_010996f0;
LAB_0109841c:
  do {
    if ((lVar25 == 0) || (uVar58 == uVar11)) {
      sqlite3CodeVerifySchema(param_1,uVar58 & 0xffffffff);
      lVar38 = *(long *)(plVar35[4] + uVar58 * 0x20 + 0x18);
      plVar44 = *(long **)(lVar38 + 0x10);
      if (plVar44 != (long *)0x0) {
        iVar15 = 0;
        iVar14 = 0;
        do {
          puVar50 = (undefined8 *)plVar44[2];
          if ((puVar39 == (undefined8 *)0x0) || (puVar39 == puVar50)) {
            lVar60 = puVar50[2];
            iVar18 = 0;
            iVar14 = ((*(uint *)(puVar50 + 6) >> 7 ^ 0xffffffff) & 1) + iVar14;
            iVar20 = 0;
            if (lVar60 != 0) {
              do {
                lVar60 = *(long *)(lVar60 + 0x28);
                iVar18 = iVar20 + 1;
                iVar20 = iVar18;
              } while (lVar60 != 0);
              iVar14 = iVar14 + iVar18;
            }
            if (iVar18 <= iVar15) {
              iVar18 = iVar15;
            }
            iVar15 = iVar18;
          }
          plVar44 = (long *)*plVar44;
        } while (plVar44 != (long *)0x0);
        if (iVar14 != 0) {
          puVar28 = (uint *)sqlite3DbMallocRawNN
                                      (plVar35,-(ulong)((uint)(iVar12 + iVar14) >> 0x1f) &
                                               0xfffffffc00000000 |
                                               (ulong)(uint)(iVar12 + iVar14) << 2);
          if (puVar28 == (uint *)0x0) break;
          if (puVar39 != (undefined8 *)0x0) {
            puVar28[1] = 0;
          }
          uVar13 = (uint)(puVar39 != (undefined8 *)0x0);
          for (plVar44 = *(long **)(lVar38 + 0x10); plVar44 != (long *)0x0;
              plVar44 = (long *)*plVar44) {
            puVar50 = (undefined8 *)plVar44[2];
            if ((puVar39 == (undefined8 *)0x0) || (puVar39 == puVar50)) {
              if (-1 < *(char *)(puVar50 + 6)) {
                uVar13 = uVar13 + 1;
                puVar28[(int)uVar13] = *(uint *)(puVar50 + 5);
              }
              lVar60 = puVar50[2];
              if (lVar60 != 0) {
                puVar53 = puVar28 + (long)(int)uVar13 + 1;
                do {
                  uVar13 = uVar13 + 1;
                  *puVar53 = *(uint *)(lVar60 + 0x58);
                  lVar60 = *(long *)(lVar60 + 0x28);
                  puVar53 = puVar53 + 1;
                } while (lVar60 != 0);
              }
            }
          }
          *puVar28 = uVar13;
          *(undefined1 *)((long)param_1 + 0x1f) = 0;
          *(undefined4 *)(param_1 + 5) = 0;
          iVar14 = (int)param_1[7];
          if ((int)param_1[7] <= iVar15 + 8) {
            iVar14 = iVar15 + 8;
          }
          *(int *)(param_1 + 7) = iVar14;
          sqlite3VdbeAddOp4(plVar57,0x99,2,uVar13,1,puVar28,0xfffffff1);
          if (0 < (int)*(uint *)(plVar57 + 0x13)) {
            *(ushort *)(plVar57[0x12] + (ulong)*(uint *)(plVar57 + 0x13) * 0x18 + -0x16) =
                 (ushort)uVar58 & 0xff;
          }
          iVar14 = sqlite3VdbeAddOp1(plVar57,0x32,2);
          uVar30 = sqlite3MPrintf(plVar35,"*** in database %s ***\n",
                                  *(undefined8 *)(plVar35[4] + uVar58 * 0x20));
          sqlite3VdbeAddOp4(plVar57,0x74,0,3,0,uVar30,0xfffffff9);
          sqlite3VdbeAddOp3(plVar57,0x6f,2,3,3);
          integrityCheckResultRow(plVar57);
          puVar47 = &sqlite3VdbeGetOp_dummy;
          if (*(char *)(*plVar57 + 99) == '\0') {
            iVar15 = (int)plVar57[0x13] + -1;
            if (-1 < iVar14) {
              iVar15 = iVar14;
            }
            puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar15 * 0x18);
          }
          *(int *)(puVar47 + 8) = (int)plVar57[0x13];
          for (plVar44 = *(long **)(lVar38 + 0x10); plVar44 != (long *)0x0;
              plVar44 = (long *)*plVar44) {
            puVar50 = (undefined8 *)plVar44[2];
            if (*(char *)((long)puVar50 + 0x3f) == '\0' &&
                (puVar39 == (undefined8 *)0x0 || puVar39 == puVar50)) {
              if (*(char *)(puVar50 + 6) < '\0') {
                for (puVar52 = (undefined8 *)puVar50[2];
                    (puVar52 != (undefined8 *)0x0 && ((*(ushort *)((long)puVar52 + 99) & 3) != 2));
                    puVar52 = (undefined8 *)puVar52[5]) {
                }
              }
              else {
                puVar52 = (undefined8 *)0x0;
              }
              sqlite3OpenTableAndIndices(param_1,puVar50,100,0,1,0,&local_d0,&local_d4);
              sqlite3VdbeAddOp2(plVar57,0x46,0,7);
              lVar38 = puVar50[2];
              if (lVar38 != 0) {
                iVar14 = 8;
                do {
                  iVar15 = (int)plVar57[0x13];
                  if (iVar15 < *(int *)((long)plVar57 + 0x9c)) {
                    puVar40 = (undefined8 *)(plVar57[0x12] + (long)iVar15 * 0x18);
                    *(int *)(plVar57 + 0x13) = iVar15 + 1;
                    *puVar40 = 0x46;
                    *(int *)(puVar40 + 1) = iVar14;
                    *(undefined4 *)((long)puVar40 + 0xc) = 0;
                    puVar40[2] = 0;
                  }
                  else {
                    growOp3(plVar57,0x46,0,iVar14,0);
                  }
                  lVar38 = *(long *)(lVar38 + 0x28);
                  iVar14 = iVar14 + 1;
                } while (lVar38 != 0);
              }
              plVar59 = local_d0;
              iVar14 = (int)local_d0;
              sqlite3VdbeAddOp2(plVar57,0x26,(ulong)local_d0 & 0xffffffff,0);
              iVar15 = sqlite3VdbeAddOp2(plVar57,0x54,7,1);
              if ((bVar51 & 0xdf) != 0x51) {
                sqlite3VdbeAddOp3(plVar57,0x5c,(ulong)plVar59 & 0xffffffff,
                                  *(short *)(puVar50 + 7) + -1,3);
                if (0 < (int)*(uint *)(plVar57 + 0x13)) {
                  *(undefined2 *)(plVar57[0x12] + (ulong)*(uint *)(plVar57 + 0x13) * 0x18 + -0x16) =
                       0x80;
                }
              }
              if (0 < *(short *)((long)puVar50 + 0x36)) {
                uVar13 = *(uint *)(puVar50 + 6);
                lVar38 = 0;
                uVar61 = 0;
                do {
                  if (uVar61 != (long)*(short *)((long)puVar50 + 0x34)) {
                    lVar56 = puVar50[1];
                    lVar60 = lVar56 + lVar38;
                    if ((uVar13 & 0x10000) != 0 || (*(byte *)(lVar60 + 8) & 0xf) != 0) {
                      if ((uVar13 >> 0x10 & 1) == 0) {
                        uVar54 = 0;
                      }
                      else {
                        uVar54 = *(int *)((long)param_1 + 0x44) - 1;
                        *(uint *)((long)param_1 + 0x44) = uVar54;
                      }
                      sqlite3ExprCodeGetColumnOfTable
                                (plVar57,puVar50,(ulong)plVar59 & 0xffffffff,uVar61 & 0xffffffff,3);
                      uVar17 = *(uint *)(plVar57 + 0x13);
                      pcVar29 = &sqlite3VdbeGetOp_dummy;
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        pcVar29 = (char *)(plVar57[0x12] + (long)(int)uVar17 * 0x18 + -0x18);
                      }
                      if ((*pcVar29 == '\\') && (0 < (int)uVar17)) {
                        *(undefined2 *)(plVar57[0x12] + (ulong)uVar17 * 0x18 + -0x16) = 0x80;
                      }
                      if ((*(byte *)(lVar60 + 8) & 0xf) != 0) {
                        if ((int)uVar17 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar40 = (undefined8 *)(plVar57[0x12] + (long)(int)uVar17 * 0x18);
                          *(uint *)(plVar57 + 0x13) = uVar17 + 1;
                          puVar40[1] = 0;
                          puVar40[2] = 0;
                          *puVar40 = 0x300000033;
                          uVar16 = uVar17;
                        }
                        else {
                          uVar16 = growOp3(plVar57,0x33,3,0,0);
                        }
                        uVar30 = sqlite3MPrintf(plVar35,"NULL value in %s.%s",*puVar50,
                                                *(undefined8 *)(lVar56 + lVar38));
                        sqlite3VdbeAddOp4(plVar57,0x74,0,3,0,uVar30,0xfffffff9);
                        if (((uVar13 >> 0x10 & 1) == 0) || ((*(byte *)(lVar60 + 8) & 0xf0) == 0x10))
                        {
                          integrityCheckResultRow(plVar57);
                        }
                        else {
                          sqlite3VdbeGoto(plVar57,uVar54);
                        }
                        puVar47 = &sqlite3VdbeGetOp_dummy;
                        uVar17 = *(uint *)(plVar57 + 0x13);
                        if (*(char *)(*plVar57 + 99) == '\0') {
                          uVar1 = uVar17 - 1;
                          if (-1 < (int)uVar16) {
                            uVar1 = uVar16;
                          }
                          puVar47 = (undefined1 *)(plVar57[0x12] + (long)(int)uVar1 * 0x18);
                        }
                        *(uint *)(puVar47 + 8) = uVar17;
                      }
                      if (((*(byte *)((long)puVar50 + 0x32) & 1) != 0) &&
                         (bVar9 = *(byte *)(lVar60 + 8) >> 4, bVar9 != 1)) {
                        bVar9 = (&DAT_0100bcab)[bVar9];
                        if ((int)uVar17 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar46 = (undefined4 *)(plVar57[0x12] + (long)(int)uVar17 * 0x18);
                          *(uint *)(plVar57 + 0x13) = uVar17 + 1;
                          *puVar46 = 0x15;
                          *(undefined8 *)(puVar46 + 1) = 3;
                          puVar46[3] = (uint)bVar9;
                          *(undefined8 *)(puVar46 + 4) = 0;
                        }
                        else {
                          uVar17 = growOp3(plVar57,0x15,3,0);
                        }
                        uVar30 = sqlite3MPrintf(plVar35,"non-%s value in %s.%s",
                                                *(undefined8 *)
                                                 ((long)&PTR_DAT_011189f0 +
                                                 ((ulong)(*(byte *)(lVar60 + 8) >> 1) & 0x78)),
                                                *puVar50,*(undefined8 *)(puVar50[1] + lVar38));
                        sqlite3VdbeAddOp4(plVar57,0x74,0,3,0,uVar30,0xfffffff9);
                        lVar60 = plVar57[3];
                        if (*(int *)(lVar60 + 0x44) + *(int *)(lVar60 + 0x48) < 0) {
                          resizeResolveLabel(lVar60,plVar57);
                        }
                        else {
                          *(int *)(*(long *)(lVar60 + 0x50) + (long)(int)~uVar54 * 4) =
                               (int)plVar57[0x13];
                        }
                        integrityCheckResultRow(plVar57);
                        puVar47 = &sqlite3VdbeGetOp_dummy;
                        if (*(char *)(*plVar57 + 99) == '\0') {
                          uVar54 = (int)plVar57[0x13] - 1;
                          if (-1 < (int)uVar17) {
                            uVar54 = uVar17;
                          }
                          puVar47 = (undefined1 *)(plVar57[0x12] + (long)(int)uVar54 * 0x18);
                        }
                        *(int *)(puVar47 + 8) = (int)plVar57[0x13];
                      }
                    }
                  }
                  uVar61 = uVar61 + 1;
                  lVar38 = lVar38 + 0x10;
                } while ((long)uVar61 < (long)*(short *)((long)puVar50 + 0x36));
              }
              if ((puVar50[4] != 0) && ((*(byte *)((long)plVar35 + 0x31) >> 1 & 1) == 0)) {
                puVar28 = (uint *)sqlite3ExprListDup(plVar35,puVar50[4],0);
                if (*(char *)((long)plVar35 + 99) == '\0') {
                  iVar18 = *(int *)((long)param_1 + 0x44) + -2;
                  iVar20 = *(int *)((long)param_1 + 0x44) + -1;
                  *(int *)(param_1 + 8) = iVar14 + 1;
                  *(int *)((long)param_1 + 0x44) = iVar18;
                  uVar13 = *puVar28;
                  if (1 < (int)uVar13) {
                    uVar61 = (ulong)uVar13 + 1;
                    puVar53 = puVar28 + (ulong)uVar13 * 6 + -4;
                    do {
                      sqlite3ExprIfFalse(param_1,*(undefined8 *)puVar53,iVar20,0);
                      uVar61 = uVar61 - 1;
                      puVar53 = puVar53 + -6;
                    } while (2 < uVar61);
                  }
                  sqlite3ExprIfTrue(param_1,*(undefined8 *)(puVar28 + 2),iVar18,0x10);
                  sqlite3VdbeResolveLabel(plVar57,iVar20);
                  *(undefined4 *)(param_1 + 8) = 0;
                  uVar30 = sqlite3MPrintf(plVar35,"CHECK constraint failed in %s",*puVar50);
                  sqlite3VdbeAddOp4(plVar57,0x74,0,3,0,uVar30,0xfffffff9);
                  integrityCheckResultRow(plVar57);
                  sqlite3VdbeResolveLabel(plVar57,iVar18);
                }
                else if (puVar28 == (uint *)0x0) goto LAB_01098c38;
                exprListDeleteNN(plVar35,puVar28);
              }
LAB_01098c38:
              if ((bVar51 & 0xdf) == 0x51) {
                sqlite3VdbeAddOp2(plVar57,5,(ulong)plVar59 & 0xffffffff,iVar15);
                puVar47 = &sqlite3VdbeGetOp_dummy;
                if (*(char *)(*plVar57 + 99) == '\0') {
                  iVar14 = (int)plVar57[0x13];
                  if (0 < iVar15) {
                    iVar14 = iVar15;
                  }
                  puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar14 * 0x18 + -0x18);
                }
                *(int *)(puVar47 + 8) = (int)plVar57[0x13];
              }
              else {
                puVar40 = (undefined8 *)puVar50[2];
                if (puVar40 != (undefined8 *)0x0) {
                  puVar32 = (undefined8 *)0x0;
                  iVar14 = 0;
                  iVar18 = -1;
                  do {
                    iVar20 = *(int *)((long)param_1 + 0x44) + -1;
                    *(int *)((long)param_1 + 0x44) = iVar20;
                    if (puVar52 != puVar40) {
                      iVar18 = sqlite3GenerateIndexKey
                                         (param_1,puVar40,(ulong)plVar59 & 0xffffffff,0,0,&local_d8,
                                          puVar32,iVar18);
                      iVar24 = (int)plVar57[0x13];
                      if (iVar24 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar24 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar24 + 1;
                        *puVar46 = 0x54;
                        puVar46[1] = iVar14 + 8;
                        *(undefined8 *)(puVar46 + 2) = 1;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        growOp3(plVar57,0x54,iVar14 + 8,1,0);
                      }
                      iVar19 = (int)plVar57[0x13];
                      uVar5 = *(ushort *)(puVar40 + 0xc);
                      iVar24 = local_d4 + iVar14;
                      if (iVar19 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar19 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar19 + 1;
                        *puVar46 = 0x1f;
                        puVar46[1] = iVar24;
                        *(undefined8 *)(puVar46 + 4) = 0;
                        puVar46[2] = iVar20;
                        puVar46[3] = iVar18;
                      }
                      else {
                        iVar19 = growOp3(plVar57,0x1f,iVar24,iVar20,iVar18);
                      }
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        lVar38 = plVar57[0x12] + (long)iVar19 * 0x18;
                        *(undefined1 *)(lVar38 + 1) = 0xfd;
                        *(uint *)(lVar38 + 0x10) = (uint)uVar5;
                      }
                      iVar20 = (int)plVar57[0x13];
                      if (iVar20 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar20 + 1;
                        *puVar46 = 0x74;
                        *(undefined8 *)(puVar46 + 1) = 0x300000000;
                        puVar46[3] = 0;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        iVar20 = growOp3(plVar57,0x74,0,3,0);
                      }
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        if (iVar20 < 0) {
                          iVar20 = (int)plVar57[0x13] + -1;
                        }
                        vdbeChangeP4Full(plVar57,plVar57[0x12] + (long)iVar20 * 0x18,&DAT_01005e37,0
                                        );
                      }
                      iVar20 = (int)plVar57[0x13];
                      if (iVar20 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar20 + 1;
                        *puVar46 = 0x6f;
                        *(undefined8 *)(puVar46 + 1) = 0x300000007;
                        puVar46[3] = 3;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        growOp3(plVar57,0x6f,7,3,3);
                      }
                      iVar20 = (int)plVar57[0x13];
                      if (iVar20 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar20 + 1;
                        *puVar46 = 0x74;
                        *(undefined8 *)(puVar46 + 1) = 0x400000000;
                        puVar46[3] = 0;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        iVar20 = growOp3(plVar57,0x74,0,4,0);
                      }
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        if (iVar20 < 0) {
                          iVar20 = (int)plVar57[0x13] + -1;
                        }
                        vdbeChangeP4Full(plVar57,plVar57[0x12] + (long)iVar20 * 0x18,
                                         " missing from index ",0);
                      }
                      iVar20 = (int)plVar57[0x13];
                      if (iVar20 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar20 + 1;
                        *puVar46 = 0x6f;
                        *(undefined8 *)(puVar46 + 1) = 0x300000004;
                        puVar46[3] = 3;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        growOp3(plVar57,0x6f,4,3,3);
                      }
                      iVar20 = (int)plVar57[0x13];
                      uVar30 = *puVar40;
                      if (iVar20 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar20 + 1;
                        *puVar46 = 0x74;
                        *(undefined8 *)(puVar46 + 1) = 0x400000000;
                        puVar46[3] = 0;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        iVar20 = growOp3(plVar57,0x74,0,4,0);
                      }
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        iVar22 = iVar20;
                        if (iVar20 < 0) {
                          iVar22 = (int)plVar57[0x13] + -1;
                        }
                        vdbeChangeP4Full(plVar57,plVar57[0x12] + (long)iVar22 * 0x18,uVar30,0);
                      }
                      iVar22 = (int)plVar57[0x13];
                      if (iVar22 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar22 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar22 + 1;
                        *puVar46 = 0x6f;
                        *(undefined8 *)(puVar46 + 1) = 0x300000004;
                        puVar46[3] = 3;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        growOp3(plVar57,0x6f,4,3,3);
                      }
                      iVar21 = integrityCheckResultRow(plVar57);
                      iVar22 = (int)plVar57[0x13];
                      puVar47 = &sqlite3VdbeGetOp_dummy;
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        iVar8 = iVar22 + -1;
                        if (-1 < iVar19) {
                          iVar8 = iVar19;
                        }
                        puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar8 * 0x18);
                      }
                      *(int *)(puVar47 + 8) = iVar22;
                      if (*(char *)((long)puVar40 + 0x62) != '\0') {
                        iVar19 = *(int *)((long)param_1 + 0x44);
                        iVar8 = iVar19 + -1;
                        *(int *)((long)param_1 + 0x44) = iVar8;
                        if (*(short *)((long)puVar40 + 0x5e) != 0) {
                          uVar61 = 0;
                          iVar22 = iVar18;
                          do {
                            lVar38 = (long)*(short *)(puVar40[1] + uVar61 * 2);
                            if ((lVar38 < 0) ||
                               ((*(byte *)(puVar50[1] + lVar38 * 0x10 + 8) & 0xf) == 0)) {
                              iVar23 = (int)plVar57[0x13];
                              if (iVar23 < *(int *)((long)plVar57 + 0x9c)) {
                                puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar23 * 0x18);
                                *(int *)(plVar57 + 0x13) = iVar23 + 1;
                                *puVar46 = 0x32;
                                puVar46[1] = iVar22;
                                puVar46[2] = iVar8;
                                puVar46[3] = 0;
                                *(undefined8 *)(puVar46 + 4) = 0;
                              }
                              else {
                                growOp3(plVar57,0x32,iVar22,iVar19 + -1,0);
                              }
                            }
                            uVar61 = uVar61 + 1;
                            iVar22 = iVar22 + 1;
                          } while (uVar61 < *(ushort *)((long)puVar40 + 0x5e));
                          iVar22 = (int)plVar57[0x13];
                        }
                        if (iVar22 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar22 * 0x18);
                          *(int *)(plVar57 + 0x13) = iVar22 + 1;
                          *puVar46 = 5;
                          puVar46[1] = iVar24;
                          *(undefined8 *)(puVar46 + 2) = 0;
                          *(undefined8 *)(puVar46 + 4) = 0;
                        }
                        else {
                          iVar22 = growOp3(plVar57,5,iVar24,0,0);
                        }
                        iVar23 = (int)plVar57[0x13];
                        if (iVar23 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar32 = (undefined8 *)(plVar57[0x12] + (long)iVar23 * 0x18);
                          *(int *)(plVar57 + 0x13) = iVar23 + 1;
                          *puVar32 = 0xb;
                          *(int *)(puVar32 + 1) = iVar8;
                          *(undefined4 *)((long)puVar32 + 0xc) = 0;
                          puVar32[2] = 0;
                        }
                        else {
                          growOp3(plVar57,0xb,0,iVar19 + -1,0);
                        }
                        iVar23 = (int)plVar57[0x13];
                        puVar47 = &sqlite3VdbeGetOp_dummy;
                        if (*(char *)(*plVar57 + 99) == '\0') {
                          iVar2 = iVar23 + -1;
                          if (-1 < iVar22) {
                            iVar2 = iVar22;
                          }
                          puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar2 * 0x18);
                        }
                        *(int *)(puVar47 + 8) = iVar23;
                        uVar5 = *(ushort *)((long)puVar40 + 0x5e);
                        if (iVar23 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar23 * 0x18);
                          *(int *)(plVar57 + 0x13) = iVar23 + 1;
                          *puVar46 = 0x28;
                          puVar46[1] = iVar24;
                          *(undefined8 *)(puVar46 + 4) = 0;
                          puVar46[2] = iVar8;
                          puVar46[3] = iVar18;
                        }
                        else {
                          iVar23 = growOp3(plVar57,0x28,iVar24,iVar19 + -1,iVar18);
                        }
                        if (*(char *)(*plVar57 + 99) == '\0') {
                          lVar38 = plVar57[0x12] + (long)iVar23 * 0x18;
                          *(undefined1 *)(lVar38 + 1) = 0xfd;
                          *(uint *)(lVar38 + 0x10) = (uint)uVar5;
                        }
                        iVar24 = (int)plVar57[0x13];
                        if (iVar24 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar24 * 0x18);
                          *(int *)(plVar57 + 0x13) = iVar24 + 1;
                          *puVar46 = 0x74;
                          *(undefined8 *)(puVar46 + 1) = 0x300000000;
                          puVar46[3] = 0;
                          *(undefined8 *)(puVar46 + 4) = 0;
                        }
                        else {
                          iVar24 = growOp3(plVar57,0x74,0,3,0);
                        }
                        if (*(char *)(*plVar57 + 99) == '\0') {
                          if (iVar24 < 0) {
                            iVar24 = (int)plVar57[0x13] + -1;
                          }
                          vdbeChangeP4Full(plVar57,plVar57[0x12] + (long)iVar24 * 0x18,
                                           "non-unique entry in index ",0);
                        }
                        iVar24 = (int)plVar57[0x13];
                        if (iVar24 < *(int *)((long)plVar57 + 0x9c)) {
                          puVar32 = (undefined8 *)(plVar57[0x12] + (long)iVar24 * 0x18);
                          *(int *)(plVar57 + 0x13) = iVar24 + 1;
                          *puVar32 = 0xb;
                          *(int *)(puVar32 + 1) = iVar20;
                          *(undefined4 *)((long)puVar32 + 0xc) = 0;
                          puVar32[2] = 0;
                        }
                        else {
                          growOp3(plVar57,0xb,0,iVar20,0);
                        }
                        lVar38 = plVar57[3];
                        if (*(int *)(lVar38 + 0x44) + *(int *)(lVar38 + 0x48) < 0) {
                          resizeResolveLabel(lVar38,plVar57);
                          iVar22 = (int)plVar57[0x13];
                        }
                        else {
                          iVar22 = (int)plVar57[0x13];
                          *(int *)(*(long *)(lVar38 + 0x50) + (long)-iVar19 * 4) = iVar22;
                        }
                      }
                      puVar47 = &sqlite3VdbeGetOp_dummy;
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        iVar20 = iVar22 + -1;
                        if (-1 < iVar21) {
                          iVar20 = iVar21;
                        }
                        puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                      }
                      *(int *)(puVar47 + 8) = iVar22;
                      if (local_d8 != 0) {
                        lVar38 = *(long *)(param_1[2] + 0x18);
                        if (*(int *)(lVar38 + 0x44) + *(int *)(lVar38 + 0x48) < 0) {
                          resizeResolveLabel();
                        }
                        else {
                          *(undefined4 *)(*(long *)(lVar38 + 0x50) + (long)(int)~local_d8 * 4) =
                               *(undefined4 *)(param_1[2] + 0x98);
                        }
                      }
                      puVar32 = puVar40;
                    }
                    puVar40 = (undefined8 *)puVar40[5];
                    iVar14 = iVar14 + 1;
                  } while (puVar40 != (undefined8 *)0x0);
                }
                sqlite3VdbeAddOp2(plVar57,5,(ulong)plVar59 & 0xffffffff,iVar15);
                puVar47 = &sqlite3VdbeGetOp_dummy;
                if (*(char *)(*plVar57 + 99) == '\0') {
                  iVar14 = (int)plVar57[0x13];
                  if (0 < iVar15) {
                    iVar14 = iVar15;
                  }
                  puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar14 * 0x18 + -0x18);
                }
                *(int *)(puVar47 + 8) = (int)plVar57[0x13];
                sqlite3VdbeLoadString(plVar57,2,"wrong # of entries in index ");
                puVar50 = (undefined8 *)puVar50[2];
                if (puVar50 != (undefined8 *)0x0) {
                  iVar15 = 8;
                  iVar14 = local_d4;
                  do {
                    if (puVar52 != puVar50) {
                      iVar18 = (int)plVar57[0x13];
                      if (iVar18 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar18 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar18 + 1;
                        *puVar46 = 0x60;
                        puVar46[1] = iVar14;
                        *(undefined8 *)(puVar46 + 2) = 3;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        growOp3(plVar57,0x60,iVar14,3,0);
                      }
                      iVar18 = (int)plVar57[0x13];
                      if (iVar18 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar18 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar18 + 1;
                        *puVar46 = 0x35;
                        puVar46[1] = iVar15;
                        *(undefined8 *)(puVar46 + 2) = 0x300000000;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        iVar18 = growOp3(plVar57,0x35,iVar15,0,3);
                      }
                      uVar13 = *(uint *)(plVar57 + 0x13);
                      if (0 < (int)uVar13) {
                        *(undefined2 *)(plVar57[0x12] + (ulong)uVar13 * 0x18 + -0x16) = 0x90;
                      }
                      uVar30 = *puVar50;
                      if ((int)uVar13 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)(int)uVar13 * 0x18);
                        *(uint *)(plVar57 + 0x13) = uVar13 + 1;
                        *puVar46 = 0x74;
                        *(undefined8 *)(puVar46 + 1) = 0x400000000;
                        puVar46[3] = 0;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        uVar13 = growOp3(plVar57,0x74,0,4,0);
                      }
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        if ((int)uVar13 < 0) {
                          uVar13 = (int)plVar57[0x13] - 1;
                        }
                        vdbeChangeP4Full(plVar57,plVar57[0x12] + (long)(int)uVar13 * 0x18,uVar30,0);
                      }
                      iVar20 = (int)plVar57[0x13];
                      if (iVar20 < *(int *)((long)plVar57 + 0x9c)) {
                        puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                        *(int *)(plVar57 + 0x13) = iVar20 + 1;
                        *puVar46 = 0x6f;
                        *(undefined8 *)(puVar46 + 1) = 0x200000004;
                        puVar46[3] = 3;
                        *(undefined8 *)(puVar46 + 4) = 0;
                      }
                      else {
                        growOp3(plVar57,0x6f,4,2,3);
                      }
                      integrityCheckResultRow(plVar57);
                      puVar47 = &sqlite3VdbeGetOp_dummy;
                      if (*(char *)(*plVar57 + 99) == '\0') {
                        iVar20 = (int)plVar57[0x13] + -1;
                        if (-1 < iVar18) {
                          iVar20 = iVar18;
                        }
                        puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar20 * 0x18);
                      }
                      *(int *)(puVar47 + 8) = (int)plVar57[0x13];
                    }
                    puVar50 = (undefined8 *)puVar50[5];
                    iVar14 = iVar14 + 1;
                    iVar15 = iVar15 + 1;
                  } while (puVar50 != (undefined8 *)0x0);
                }
              }
            }
          }
        }
      }
    }
    uVar58 = uVar58 + 1;
  } while ((long)uVar58 < (long)(int)plVar35[5]);
LAB_010995f4:
  lVar25 = sqlite3VdbeAddOpList(plVar57,7,sqlite3Pragma_endCode);
  if (lVar25 != 0) {
    *(undefined1 *)(lVar25 + 0x31) = 0xff;
    *(undefined1 *)(lVar25 + 0x79) = 0xff;
    *(uint *)(lVar25 + 8) = 1 - (uint)local_98;
    *(undefined **)(lVar25 + 0x40) = &DAT_01003043;
    *(char **)(lVar25 + 0x88) = "database disk image is malformed";
  }
  iVar12 = (int)plVar57[0x13] + -2;
  if (*(char *)(*plVar57 + 99) == '\0') {
    *(int *)(plVar57[0x12] + 0xc) = iVar12;
  }
  else {
    DAT_0111a8a4 = iVar12;
  }
  goto LAB_010996f0;
joined_r0x01097f90:
  if (lVar25 != 0) {
    if ((*(ushort *)(lVar25 + 99) & 3) != 2) goto code_r0x01097fa4;
    lVar60 = *(long *)(lVar25 + 0x30);
joined_r0x01097244:
    if (lVar60 == 0) {
      iVar12 = -0x8000;
    }
    else {
      iVar12 = -1;
      plVar44 = (long *)(plVar35[4] + 0x18);
      do {
        lVar56 = *plVar44;
        iVar12 = iVar12 + 1;
        plVar44 = plVar44 + 4;
      } while (lVar56 != lVar60);
    }
    lVar38 = *(long *)(&DAT_01106fd0 + lVar38);
    uVar34 = 3;
    if (lVar38 != 0) {
      uVar34 = 6;
    }
    lVar60 = 0x5e;
    if (lVar38 != 0) {
      lVar60 = 0x60;
    }
    uVar5 = *(ushort *)(lVar25 + lVar60);
    *(undefined4 *)(param_1 + 7) = uVar34;
    lVar60 = *(long *)(lVar25 + 0x18);
    sqlite3CodeVerifySchema(param_1,iVar12);
    if ((ulong)uVar5 != 0) {
      uVar58 = 0;
      do {
        sVar6 = *(short *)(*(long *)(lVar25 + 8) + uVar58 * 2);
        uVar61 = (ulong)sVar6;
        if (sVar6 < 0) {
          uVar30 = 0;
        }
        else {
          uVar30 = *(undefined8 *)
                    (*(long *)(lVar60 + 8) +
                    (-(uVar61 >> 0x1f & 1) & 0xfffffff000000000 | (uVar61 & 0xffffffff) << 4));
        }
        sqlite3VdbeMultiLoad(plVar57,1,&DAT_010044cd,uVar58 & 0xffffffff,uVar61,uVar30);
        if (lVar38 != 0) {
          sqlite3VdbeMultiLoad
                    (plVar57,4,&DAT_010044d2,*(undefined1 *)(*(long *)(lVar25 + 0x38) + uVar58),
                     *(undefined8 *)(*(long *)(lVar25 + 0x40) + uVar58 * 8),
                     uVar58 < *(ushort *)(lVar25 + 0x5e));
        }
        sqlite3VdbeAddOp2(plVar57,0x52,1,(int)param_1[7]);
        uVar58 = uVar58 + 1;
      } while (uVar5 != uVar58);
    }
  }
  goto LAB_010996f0;
code_r0x01097fa4:
  lVar25 = *(long *)(lVar25 + 0x28);
  goto joined_r0x01097f90;
LAB_01096510:
  do {
    if (dest_00 == (c_char *)0x0) {
      puVar50 = (undefined8 *)puVar39[2];
      puVar39 = (undefined8 *)*puVar39;
    }
    else {
      puVar50 = (undefined8 *)sqlite3LocateTable(param_1,0,dest_00,local_f0);
      puVar39 = (undefined8 *)0x0;
    }
    if (((puVar50 != (undefined8 *)0x0) && (*(char *)((long)puVar50 + 0x3f) == '\0')) &&
       (puVar50[9] != 0)) {
      if (puVar50[0xc] == 0) {
        uVar58 = 0xffff8000;
      }
      else {
        uVar58 = 0xffffffff;
        plVar44 = (long *)(plVar35[4] + 0x18);
        do {
          lVar25 = *plVar44;
          uVar58 = (ulong)((int)uVar58 + 1);
          plVar44 = plVar44 + 4;
        } while (lVar25 != puVar50[0xc]);
      }
      local_f0 = *(byte **)(plVar35[4] + (-(uVar58 >> 0x1f) & 0xffffffe000000000 | uVar58 << 5));
      sqlite3CodeVerifySchema(param_1,uVar58);
      sqlite3TableLock(param_1,uVar58,*(undefined4 *)(puVar50 + 5),0,*puVar50);
      iVar15 = iVar12 + *(short *)((long)puVar50 + 0x36);
      if ((int)param_1[7] < iVar15) {
        *(int *)(param_1 + 7) = iVar15;
      }
      sqlite3OpenTable(param_1,0,uVar58,puVar50,100);
      sqlite3VdbeLoadString(plVar57,iVar14 + 1,*puVar50);
      lVar25 = puVar50[9];
      if (lVar25 == 0) {
        iVar15 = 1;
      }
      else {
        iVar15 = 1;
        do {
          puVar52 = (undefined8 *)sqlite3FindTable(plVar35,*(undefined8 *)(lVar25 + 0x10),local_f0);
          if (puVar52 != (undefined8 *)0x0) {
            local_98 = 0;
            sqlite3TableLock(param_1,uVar58,*(undefined4 *)(puVar52 + 5),0,*puVar52);
            iVar18 = sqlite3FkLocateIndex(param_1,puVar52,lVar25,&local_98,0);
            uVar61 = local_98;
            if (iVar18 != 0) goto LAB_010996f0;
            if (local_98 == 0) {
              sqlite3OpenTable(param_1,iVar15,uVar58,puVar52,100);
            }
            else {
              sqlite3VdbeAddOp3(plVar57,100,iVar15,*(undefined4 *)(local_98 + 0x58),uVar58);
              sqlite3VdbeSetP4KeyInfo(param_1,uVar61);
            }
          }
          lVar25 = *(long *)(lVar25 + 8);
          iVar15 = iVar15 + 1;
        } while (lVar25 != 0);
      }
      if (*(int *)((long)param_1 + 0x34) < iVar15) {
        *(int *)((long)param_1 + 0x34) = iVar15;
      }
      iVar15 = sqlite3VdbeAddOp1(plVar57,0x26,0);
      lVar25 = puVar50[9];
      if (lVar25 != 0) {
        iVar18 = 1;
        do {
          lVar38 = sqlite3FindTable(plVar35,*(undefined8 *)(lVar25 + 0x10),local_f0);
          local_98 = 0;
          local_d0 = (long *)0x0;
          if (lVar38 != 0) {
            sqlite3FkLocateIndex(param_1,lVar38,lVar25,&local_98,&local_d0);
          }
          plVar44 = local_d0;
          iVar20 = *(int *)((long)param_1 + 0x44);
          *(int *)((long)param_1 + 0x44) = iVar20 + -1;
          uVar11 = *(uint *)(lVar25 + 0x28);
          uVar58 = (ulong)uVar11;
          if ((int)param_1[7] < (int)(uVar11 + iVar12)) {
            *(uint *)(param_1 + 7) = uVar11 + iVar12;
          }
          if (0 < (int)uVar11) {
            plVar59 = (long *)(lVar25 + 0x40);
            lVar60 = 0;
            iVar24 = iVar14 + 6;
            plVar55 = local_d0;
            do {
              plVar3 = plVar59;
              if (plVar44 != (long *)0x0) {
                plVar3 = plVar55;
              }
              sqlite3ExprCodeGetColumnOfTable(plVar57,puVar50,0,(int)*plVar3,iVar24);
              iVar19 = (int)plVar57[0x13];
              if (iVar19 < *(int *)((long)plVar57 + 0x9c)) {
                puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar19 * 0x18);
                *(int *)(plVar57 + 0x13) = iVar19 + 1;
                *puVar46 = 0x32;
                puVar46[1] = iVar24;
                puVar46[2] = iVar20 + -1;
                puVar46[3] = 0;
                *(undefined8 *)(puVar46 + 4) = 0;
              }
              else {
                growOp3(plVar57,0x32,iVar24,iVar20 + -1,0);
              }
              uVar58 = (ulong)*(int *)(lVar25 + 0x28);
              lVar60 = lVar60 + 1;
              iVar24 = iVar24 + 1;
              plVar55 = (long *)((long)plVar55 + 4);
              plVar59 = plVar59 + 2;
            } while (lVar60 < (long)uVar58);
          }
          if (local_98 == 0) {
            if (lVar38 != 0) {
              sqlite3VdbeAddOp3(plVar57,0x20,iVar18,(int)plVar57[0x13] + 2,iVar14 + 6);
              sqlite3VdbeGoto(plVar57,iVar20 + -1);
            }
          }
          else {
            uVar30 = sqlite3IndexAffinityStr(plVar35);
            sqlite3VdbeAddOp4(plVar57,0x5f,iVar14 + 6,uVar58 & 0xffffffff,iVar14 + 5,uVar30,
                              *(undefined4 *)(lVar25 + 0x28));
            sqlite3VdbeAddOp4Int(plVar57,0x1f,iVar18,iVar20 + -1,iVar14 + 5,0);
          }
          uVar34 = 0x85;
          if ((*(uint *)(puVar50 + 6) & 0x80) != 0) {
            uVar34 = 0x49;
          }
          sqlite3VdbeAddOp2(plVar57,uVar34,0,iVar14 + 2);
          sqlite3VdbeMultiLoad
                    (plVar57,iVar14 + 3,&DAT_010044d3,*(undefined8 *)(lVar25 + 0x10),iVar18 + -1);
          iVar24 = (int)plVar57[0x13];
          if (iVar24 < *(int *)((long)plVar57 + 0x9c)) {
            puVar46 = (undefined4 *)(plVar57[0x12] + (long)iVar24 * 0x18);
            *(int *)(plVar57 + 0x13) = iVar24 + 1;
            *puVar46 = 0x52;
            puVar46[1] = iVar14 + 1;
            *(undefined8 *)(puVar46 + 2) = 4;
            *(undefined8 *)(puVar46 + 4) = 0;
          }
          else {
            growOp3(plVar57,0x52,iVar14 + 1,4,0);
          }
          lVar38 = plVar57[3];
          if (*(int *)(lVar38 + 0x44) + *(int *)(lVar38 + 0x48) < 0) {
            resizeResolveLabel(lVar38,plVar57);
          }
          else {
            *(int *)(*(long *)(lVar38 + 0x50) + (long)-iVar20 * 4) = (int)plVar57[0x13];
          }
          plVar44 = local_d0;
          if (local_d0 != (long *)0x0) {
            if (plVar35[0x5f] == 0) {
              if (local_d0 < (long *)plVar35[0x3d]) {
                if (local_d0 < (long *)plVar35[0x3b]) {
                  if (local_d0 < (long *)plVar35[0x3c]) goto LAB_010969c0;
                  *local_d0 = plVar35[0x38];
                  plVar35[0x38] = (long)local_d0;
                }
                else {
                  *local_d0 = plVar35[0x3a];
                  plVar35[0x3a] = (long)local_d0;
                }
              }
              else {
LAB_010969c0:
                if (sqlite3Config != 0) {
                  iVar20 = (*DAT_01118580)(local_d0);
                  sqlite3Stat = sqlite3Stat - iVar20;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(plVar44);
              }
            }
            else {
              measureAllocationSize(plVar35);
            }
          }
          lVar25 = *(long *)(lVar25 + 8);
          iVar18 = iVar18 + 1;
        } while (lVar25 != 0);
      }
      sqlite3VdbeAddOp2(plVar57,5,0,iVar15 + 1);
      puVar47 = &sqlite3VdbeGetOp_dummy;
      if (*(char *)(*plVar57 + 99) == '\0') {
        iVar18 = (int)plVar57[0x13] + -1;
        if (-1 < iVar15) {
          iVar18 = iVar15;
        }
        puVar47 = (undefined1 *)(plVar57[0x12] + (long)iVar18 * 0x18);
      }
      *(int *)(puVar47 + 8) = (int)plVar57[0x13];
    }
  } while (puVar39 != (undefined8 *)0x0);
  goto LAB_010996f0;
LAB_01096cd0:
  uVar11 = (uint)dest_00[lVar25];
  if (uVar11 == (byte)(&DAT_01004c14)[lVar25]) {
    if (uVar11 == 0) goto LAB_010998c8;
  }
  else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)(&DAT_01004c14)[lVar25]])
  goto code_r0x01096cf0;
  lVar25 = lVar25 + 1;
  goto LAB_01096cd0;
code_r0x01096cf0:
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_011079b0;
  do {
    uVar11 = (uint)dest_00[lVar25];
    if (uVar11 == (byte)(&DAT_01004c2f)[lVar25]) {
      if (uVar11 == 0) goto LAB_010998c8;
    }
    else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)(&DAT_01004c2f)[lVar25]]
            ) break;
    lVar25 = lVar25 + 1;
  } while( true );
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_011079c0;
  do {
    uVar11 = (uint)dest_00[lVar25];
    if (uVar11 == (byte)"UTF-16le"[lVar25]) {
      if (uVar11 == 0) goto LAB_010998c8;
    }
    else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)"UTF-16le"[lVar25]])
    break;
    lVar25 = lVar25 + 1;
  } while( true );
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_011079d0;
  do {
    uVar11 = (uint)dest_00[lVar25];
    if (uVar11 == (byte)"UTF-16be"[lVar25]) {
      if (uVar11 == 0) goto LAB_010998c8;
    }
    else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)"UTF-16be"[lVar25]])
    break;
    lVar25 = lVar25 + 1;
  } while( true );
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_011079e0;
  do {
    uVar11 = (uint)dest_00[lVar25];
    if (uVar11 == (byte)(&DAT_01003792)[lVar25]) {
      if (uVar11 == 0) goto LAB_010998c8;
    }
    else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)(&DAT_01003792)[lVar25]]
            ) break;
    lVar25 = lVar25 + 1;
  } while( true );
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_011079f0;
  do {
    uVar11 = (uint)dest_00[lVar25];
    if (uVar11 == (byte)(&DAT_01003870)[lVar25]) {
      if (uVar11 == 0) goto LAB_010998c8;
    }
    else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)(&DAT_01003870)[lVar25]]
            ) break;
    lVar25 = lVar25 + 1;
  } while( true );
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_01107a00;
  do {
    uVar11 = (uint)dest_00[lVar25];
    if (uVar11 == (byte)(&DAT_01004cae)[lVar25]) {
      if (uVar11 == 0) goto LAB_010998c8;
    }
    else if (sqlite3UpperToLower[uVar11] != sqlite3UpperToLower[(uint)(byte)(&DAT_01004cae)[lVar25]]
            ) break;
    lVar25 = lVar25 + 1;
  } while( true );
  lVar25 = 0;
  ppuVar37 = (undefined **)&UNK_01107a10;
  do {
    bVar51 = dest_00[lVar25];
    if (bVar51 == (&DAT_01004ca8)[lVar25]) {
      if (bVar51 == 0) break;
    }
    else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[(byte)(&DAT_01004ca8)[lVar25]]) {
      sqlite3ErrorMsg(param_1,"unsupported encoding: %s",dest_00);
      goto LAB_010996f0;
    }
    lVar25 = lVar25 + 1;
  } while( true );
LAB_010998c8:
  cVar10 = '\x02';
  if (*(char *)(ppuVar37 + 1) != '\0') {
    cVar10 = *(char *)(ppuVar37 + 1);
  }
  *(char *)(*(long *)(plVar35[4] + 0x18) + 0x71) = cVar10;
  sqlite3SetTextEncoding();
  goto LAB_010996f8;
LAB_01098230:
  bVar51 = *pbVar43;
  if (bVar51 == *pcVar29) {
    if (bVar51 == 0) goto code_r0x01098244;
  }
  else if (sqlite3UpperToLower[bVar51] != sqlite3UpperToLower[(byte)*pcVar29]) goto LAB_0109824c;
  pbVar43 = pbVar43 + 1;
  pcVar29 = pcVar29 + 1;
  goto LAB_01098230;
LAB_01095cf8:
  lVar25 = lVar25 + 1;
  goto LAB_01095cfc;
code_r0x01098244:
  sqlite3ResetAllSchemasOfConnection(plVar35);
LAB_0109824c:
  sqlite3VdbeAddOp0(plVar57,0xa4);
  setAllPagerFlags(plVar35);
LAB_010996f0:
  if (plVar35 != (long *)0x0) {
LAB_010996f8:
    if (plVar35[0x5f] != 0) {
      measureAllocationSize(plVar35,dest);
      goto LAB_010997b8;
    }
    if (dest < (____u8)plVar35[0x3d]) {
      if ((____u8)plVar35[0x3b] <= dest) {
        *(long *)dest = plVar35[0x3a];
        plVar35[0x3a] = (long)dest;
        goto LAB_010997b8;
      }
      if ((____u8)plVar35[0x3c] <= dest) {
        *(long *)dest = plVar35[0x38];
        plVar35[0x38] = (long)dest;
        goto LAB_010997b8;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar12 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar12;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest);
LAB_010997b8:
  if (dest_00 == (c_char *)0x0) {
    return;
  }
  if (plVar35 != (long *)0x0) {
    if (plVar35[0x5f] != 0) {
      measureAllocationSize(plVar35,dest_00);
      return;
    }
    if (dest_00 < (c_char *)plVar35[0x3d]) {
      if ((c_char *)plVar35[0x3b] <= dest_00) {
        *(long *)dest_00 = plVar35[0x3a];
        plVar35[0x3a] = (long)dest_00;
        return;
      }
      if ((c_char *)plVar35[0x3c] <= dest_00) {
        *(long *)dest_00 = plVar35[0x38];
        plVar35[0x38] = (long)dest_00;
        return;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar12 = (*DAT_01118580)(dest_00);
    sqlite3Stat = sqlite3Stat - iVar12;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest_00);
  return;
}

