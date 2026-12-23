
uint sqlite3_step(____const_u8 param_1,undefined8 param_2)

{
  bool bVar1;
  char *pcVar2;
  char *pcVar3;
  long *plVar4;
  char cVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  int *piVar11;
  usize uVar12;
  ____u8 dest;
  undefined8 extraout_x1;
  undefined8 extraout_x1_00;
  char *pcVar13;
  byte bVar14;
  long lVar15;
  undefined8 *puVar16;
  byte *pbVar17;
  undefined1 uVar18;
  ushort uVar19;
  undefined4 uVar20;
  long lVar21;
  undefined8 uVar22;
  ulong uVar23;
  ____const_u8 puVar24;
  long *plVar25;
  long lVar26;
  int iVar27;
  undefined8 *puVar28;
  ulong uVar29;
  undefined2 uVar30;
  byte *pbVar31;
  uint *puVar32;
  c_char *pcVar33;
  long lVar34;
  uint uVar35;
  long lVar36;
  long lVar37;
  int iVar38;
  int iVar39;
  undefined8 *puVar40;
  int iVar41;
  ulong uVar42;
  int iVar43;
  undefined8 uVar44;
  undefined8 uVar45;
  undefined8 uVar46;
  undefined8 uVar47;
  undefined8 uVar48;
  double local_1b8;
  long lStack_1b0;
  uint local_1a8;
  undefined8 local_1a4;
  undefined2 local_19c;
  ____const_u8 local_78;
  
  if (param_1 == (____const_u8)0x0) {
    pcVar13 = "API called with NULL prepared statement";
LAB_01037f7c:
    sqlite3_log(0x15,pcVar13);
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x14ccd,&DAT_01004379);
    return 0x15;
  }
  lVar15 = *(long *)param_1;
  if (lVar15 == 0) {
    pcVar13 = "API called with finalized prepared statement";
    goto LAB_01037f7c;
  }
  iVar9 = 0;
  param_1[0xcd] = 0;
LAB_010371e8:
  if (*(int *)(param_1 + 0x24) != 0x2df20da3) {
    lVar34 = *(long *)param_1;
    if (0 < *(long *)(param_1 + 0xc0)) {
      invokeProfileCallback(lVar34,param_1);
      param_2 = extraout_x1;
    }
    iVar6 = sqlite3VdbeReset(param_1,param_2);
    param_1[0x24] = 0xa3;
    param_1[0x25] = 0xd;
    param_1[0x26] = 0xf2;
    param_1[0x27] = 0x2d;
    param_1[0x38] = 0;
    param_1[0x39] = 0;
    param_1[0x3a] = 0;
    param_1[0x3b] = 0;
    param_1[0xca] = 2;
    param_1[0xcb] = 0xff;
    param_1[0x40] = 0;
    param_1[0x41] = 0;
    param_1[0x42] = 0;
    param_1[0x43] = 0;
    param_1[0x44] = 0;
    param_1[0x45] = 0;
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    param_1[0x30] = 1;
    param_1[0x31] = 0;
    param_1[0x32] = 0;
    param_1[0x33] = 0;
    param_1[0x34] = 0xff;
    param_1[0x35] = 0xff;
    param_1[0x36] = 0xff;
    param_1[0x37] = 0xff;
    param_1[0x48] = 0;
    param_1[0x49] = 0;
    param_1[0x4a] = 0;
    param_1[0x4b] = 0;
    param_1[0x58] = 0;
    param_1[0x59] = 0;
    param_1[0x5a] = 0;
    param_1[0x5b] = 0;
    param_1[0x5c] = 0;
    param_1[0x5d] = 0;
    param_1[0x5e] = 0;
    param_1[0x5f] = 0;
    if ((iVar6 != 0) || (*(char *)(lVar34 + 99) != '\0')) {
      apiHandleError(lVar34,iVar6);
    }
  }
  puVar40 = *(undefined8 **)param_1;
  if (*(char *)((long)puVar40 + 99) != '\0') goto LAB_01038120;
  uVar19 = *(ushort *)(param_1 + 0xce);
  if (*(int *)(param_1 + 0x34) < 0) {
    if ((uVar19 & 3) == 0) {
      if (*(int *)(puVar40 + 0x1a) == 0) {
        *(undefined4 *)(puVar40 + 0x32) = 0;
      }
      if ((((*(byte *)((long)puVar40 + 0x6a) & 0x82) != 0) &&
          (*(char *)((long)puVar40 + 0xc5) == '\0')) && (*(long *)(param_1 + 0xf8) != 0)) {
        piVar11 = (int *)*puVar40;
        if ((*piVar11 < 2) || (*(code **)(piVar11 + 0x22) == (code *)0x0)) {
          (**(code **)(piVar11 + 0x1e))(piVar11,&local_1b8);
          *(long *)(param_1 + 0xc0) = (long)(local_1b8 * 86400000.0);
        }
        else {
          (**(code **)(piVar11 + 0x22))(piVar11,param_1 + 0xc0);
        }
      }
      *(int *)(puVar40 + 0x1a) = *(int *)(puVar40 + 0x1a) + 1;
      uVar19 = *(ushort *)(param_1 + 0xce);
      if ((uVar19 >> 7 & 1) == 0) {
        *(int *)(puVar40 + 0x1b) = *(int *)(puVar40 + 0x1b) + 1;
        uVar19 = *(ushort *)(param_1 + 0xce);
      }
      if ((uVar19 >> 8 & 1) != 0) {
        *(int *)((long)puVar40 + 0xd4) = *(int *)((long)puVar40 + 0xd4) + 1;
        uVar19 = *(ushort *)(param_1 + 0xce);
      }
      param_1[0x34] = 0;
      param_1[0x35] = 0;
      param_1[0x36] = 0;
      param_1[0x37] = 0;
      goto joined_r0x010376bc;
    }
    param_1[0x38] = 0x11;
    param_1[0x39] = 0;
    param_1[0x3a] = 0;
    param_1[0x3b] = 0;
    if ((char)param_1[0xcc] < '\0') {
      uVar10 = sqlite3VdbeTransferError(param_1);
    }
    else {
      uVar10 = 1;
    }
  }
  else {
joined_r0x010376bc:
    if ((uVar19 & 0xc) == 0) {
      *(int *)((long)puVar40 + 0xdc) = *(int *)((long)puVar40 + 0xdc) + 1;
      uVar10 = sqlite3VdbeExec(param_1);
      *(int *)((long)puVar40 + 0xdc) = *(int *)((long)puVar40 + 0xdc) + -1;
      if (uVar10 != 100) goto LAB_010376ec;
    }
    else {
      lVar34 = *(long *)param_1;
      if ((uVar19 & 0xc) == 4) {
        bVar14 = 1;
      }
      else {
        bVar14 = *(byte *)(lVar34 + 0x33) & 1;
      }
      lVar36 = *(long *)(param_1 + 0x70);
      releaseMemArray(lVar36 + 0x38,8);
      param_1[0xa8] = 0;
      param_1[0xa9] = 0;
      param_1[0xaa] = 0;
      param_1[0xab] = 0;
      param_1[0xac] = 0;
      param_1[0xad] = 0;
      param_1[0xae] = 0;
      param_1[0xaf] = 0;
      if (*(int *)(param_1 + 0x38) == 7) {
        if ((*(char *)(lVar34 + 99) == '\0') && (*(char *)(lVar34 + 100) == '\0')) {
          *(undefined1 *)(lVar34 + 99) = 1;
          if (0 < *(int *)(lVar34 + 0xdc)) {
            *(undefined4 *)(lVar34 + 400) = 1;
          }
          *(undefined2 *)(lVar34 + 0x19c) = 0;
          *(int *)(lVar34 + 0x198) = *(int *)(lVar34 + 0x198) + 1;
          if (*(long *)(lVar34 + 0x158) != 0) {
            *(undefined4 *)(*(long *)(lVar34 + 0x158) + 0x18) = 7;
          }
        }
        uVar10 = 1;
      }
      else {
        if (bVar14 == 0) {
          uVar19 = *(ushort *)(param_1 + 0xce);
          iVar6 = *(int *)(param_1 + 0x98);
          lVar21 = 0;
LAB_010373c8:
          uVar42 = 0;
          puVar16 = (undefined8 *)0x0;
        }
        else {
          lVar26 = *(long *)(param_1 + 0x70);
          uVar19 = *(ushort *)(param_1 + 0xce);
          iVar6 = *(int *)(param_1 + 0x98);
          lVar21 = lVar26 + 0x1f8;
          if ((*(ushort *)(lVar26 + 0x200) >> 4 & 1) == 0) goto LAB_010373c8;
          puVar16 = *(undefined8 **)(lVar26 + 0x208);
          uVar10 = *(int *)(lVar26 + 0x204) >> 3;
          uVar42 = (ulong)uVar10;
          if (0 < (int)uVar10) {
            if (uVar10 != 1) {
              iVar8 = 0;
              uVar23 = uVar42 & 0x7ffffffe;
              plVar25 = puVar16 + 1;
              uVar29 = uVar42 & 0x7ffffffe;
              do {
                plVar4 = plVar25 + -1;
                lVar26 = *plVar25;
                uVar29 = uVar29 - 2;
                plVar25 = plVar25 + 2;
                iVar6 = *(int *)(*plVar4 + 8) + iVar6;
                iVar8 = *(int *)(lVar26 + 8) + iVar8;
                if (uVar29 == 0) goto LAB_01037f5c;
              } while( true );
            }
            uVar23 = 0;
            do {
              plVar25 = puVar16 + uVar23;
              uVar23 = uVar23 + 1;
              iVar8 = *(int *)(*plVar25 + 8);
LAB_01037f5c:
              iVar6 = iVar8 + iVar6;
            } while (uVar42 != uVar23);
          }
        }
        iVar8 = *(int *)(param_1 + 0x34);
        iVar39 = iVar8 + 1;
        if (iVar8 < iVar6) {
          iVar38 = iVar8;
          iVar39 = iVar8 + 1;
          do {
            iVar41 = iVar38 - *(int *)(param_1 + 0x98);
            puVar24 = param_1 + 0x90;
            iVar43 = iVar38;
            if (*(int *)(param_1 + 0x98) <= iVar38) {
              puVar24 = (____const_u8)*puVar16;
              iVar27 = *(int *)(puVar24 + 8);
              iVar43 = iVar41;
              if (iVar27 <= iVar41) {
                puVar28 = puVar16;
                do {
                  puVar28 = puVar28 + 1;
                  puVar24 = (____const_u8)*puVar28;
                  iVar43 = iVar43 - iVar27;
                  iVar27 = *(int *)(puVar24 + 8);
                } while (iVar27 <= iVar43);
              }
            }
            lVar26 = *(long *)puVar24;
            if ((bVar14 != 0) &&
               (lVar37 = lVar26 + (long)iVar43 * 0x18, *(char *)(lVar37 + 1) == -4)) {
              iVar41 = (int)uVar42;
              if (iVar41 < 1) {
                uVar23 = 0;
LAB_010374a8:
                if ((int)uVar23 != iVar41) goto LAB_01037518;
              }
              else {
                uVar23 = 0;
                do {
                  if (puVar16[uVar23] == *(long *)(lVar37 + 0x10)) goto LAB_010374a8;
                  uVar23 = uVar23 + 1;
                } while (uVar42 != uVar23);
              }
              iVar27 = (iVar41 + 1U) * 8;
              iVar7 = sqlite3VdbeMemGrow(lVar21,iVar27,iVar41 != 0);
              *(int *)(param_1 + 0x38) = iVar7;
              if (iVar7 != 0) {
                uVar10 = 1;
                goto LAB_01037560;
              }
              puVar16 = *(undefined8 **)(lVar21 + 0x10);
              puVar16[iVar41] = *(undefined8 *)(lVar37 + 0x10);
              uVar42 = (ulong)(iVar41 + 1U);
              *(int *)(lVar21 + 0xc) = iVar27;
              *(ushort *)(lVar21 + 8) = *(ushort *)(lVar21 + 8) & 0x3e40 | 0x10;
              iVar6 = *(int *)(*(long *)(lVar37 + 0x10) + 8) + iVar6;
            }
LAB_01037518:
            if ((uVar19 & 0xc) != 8) {
              iVar39 = iVar8 + 1;
LAB_01037588:
              *(int *)(param_1 + 0x34) = iVar39;
              if (*(int *)(lVar34 + 400) == 0) {
                local_1a8 = 0;
                pbVar31 = (byte *)(lVar26 + (long)iVar43 * 0x18);
                local_1a4 = 1000000000;
                local_19c = 0;
                lStack_1b0 = 0;
                local_1b8 = 0.0;
                pcVar33 = (c_char *)0x1002f82;
                switch(pbVar31[1]) {
                case 0xef:
                case 0xfb:
                  break;
                case 0xf0:
                  pcVar13 = *(char **)(*(long *)(pbVar31 + 0x10) + 8);
                  goto LAB_01037b20;
                case 0xf1:
                  puVar32 = *(uint **)(pbVar31 + 0x10);
                  uVar10 = *puVar32;
                  if (uVar10 != 0) {
                    uVar35 = 1;
                    do {
                      uVar20 = 0x5b;
                      if (uVar35 != 1) {
                        uVar20 = 0x2c;
                      }
                      sqlite3_str_appendf(&local_1b8,&DAT_0100119c,uVar20,puVar32[uVar35]);
                      uVar35 = uVar35 + 1;
                    } while (uVar35 <= uVar10);
                    uVar10 = local_1a4._4_4_;
                    if (local_1a4._4_4_ + 1 < local_1a8) {
                      local_1a4 = CONCAT44(local_1a4._4_4_ + 1,(int)local_1a4);
                      uVar18 = 0x5d;
                      goto LAB_01037c08;
                    }
                  }
                  pcVar13 = "]";
LAB_01037c54:
                  enlargeAndAppend(&local_1b8,pcVar13,1);
                  break;
                case 0xf2:
                  puVar16 = *(undefined8 **)(pbVar31 + 0x10);
                  goto LAB_01037b78;
                case 0xf3:
                  puVar16 = *(undefined8 **)(pbVar31 + 0x10);
LAB_01037b94:
                  sqlite3_str_appendf(*puVar16,&local_1b8,"%.16g");
                  break;
                case 0xf4:
                  sqlite3_str_appendf(&local_1b8,"vtab:%p",
                                      *(undefined8 *)(*(long *)(pbVar31 + 0x10) + 0x10));
                  break;
                case 0xf5:
                  puVar16 = *(undefined8 **)(pbVar31 + 0x10);
                  uVar19 = *(ushort *)(puVar16 + 1);
                  if ((uVar19 >> 1 & 1) != 0) {
                    pbVar17 = (byte *)(puVar16 + 2);
                    goto LAB_01037c6c;
                  }
                  if ((uVar19 & 0x24) == 0) {
                    if ((uVar19 >> 3 & 1) == 0) {
                      pcVar33 = &UNK_0100530f;
                      if ((uVar19 & 1) != 0) {
                        pcVar33 = (c_char *)0x10049a7;
                      }
                      goto switchD_01037618_caseD_fc;
                    }
                    goto LAB_01037b94;
                  }
LAB_01037b78:
                  sqlite3_str_appendf(&local_1b8,"%lld",*puVar16);
                  break;
                default:
                  pbVar17 = pbVar31 + 0x10;
                  goto LAB_01037c6c;
                case 0xf7:
                  lVar21 = *(long *)(pbVar31 + 0x10);
                  sqlite3_str_appendf(&local_1b8,&DAT_01003f2e,*(undefined2 *)(lVar21 + 6));
                  if (*(short *)(lVar21 + 6) != 0) {
                    uVar42 = 0;
                    do {
                      puVar16 = *(undefined8 **)(lVar21 + 0x20 + uVar42 * 8);
                      if (puVar16 == (undefined8 *)0x0) {
                        pcVar13 = "";
                      }
                      else {
                        pcVar13 = (char *)*puVar16;
                      }
                      iVar6 = strcmp(pcVar13,"BINARY");
                      bVar14 = *(byte *)(*(long *)(lVar21 + 0x18) + uVar42);
                      pcVar2 = "B";
                      if (iVar6 != 0) {
                        pcVar2 = pcVar13;
                      }
                      pcVar13 = "";
                      if ((bVar14 & 1) != 0) {
                        pcVar13 = "-";
                      }
                      pcVar3 = "";
                      if ((bVar14 & 2) != 0) {
                        pcVar3 = "N.";
                      }
                      sqlite3_str_appendf(&local_1b8,",%s%s%s",pcVar13,pcVar3,pcVar2);
                      uVar42 = uVar42 + 1;
                    } while (uVar42 < *(ushort *)(lVar21 + 6));
                  }
                  uVar10 = local_1a4._4_4_;
                  if (local_1a8 <= local_1a4._4_4_ + 1) {
                    pcVar13 = ")";
                    goto LAB_01037c54;
                  }
                  local_1a4 = CONCAT44(local_1a4._4_4_ + 1,(int)local_1a4);
                  uVar18 = 0x29;
LAB_01037c08:
                  *(undefined1 *)(lStack_1b0 + (ulong)uVar10) = uVar18;
                  break;
                case 0xf8:
                  pcVar13 = *(char **)(pbVar31 + 0x10);
LAB_01037b20:
                  sqlite3_str_appendf(&local_1b8,"%s(%d)",*(undefined8 *)(pcVar13 + 0x38),
                                      (long)*pcVar13);
                  break;
                case 0xfa:
                  pbVar17 = *(byte **)(pbVar31 + 0x10);
LAB_01037c6c:
                  pcVar33 = *(c_char **)pbVar17;
                  if (pcVar33 != (c_char *)0x0) {
switchD_01037618_caseD_fc:
                    uVar12 = strlen(pcVar33);
                    enlargeAndAppend(&local_1b8,pcVar33,(uint)uVar12 & 0x3fffffff);
                  }
                  break;
                case 0xfc:
                  goto switchD_01037618_caseD_fc;
                case 0xfd:
                  sqlite3_str_appendf(&local_1b8,"%d",*(undefined4 *)(pbVar31 + 0x10));
                  break;
                case 0xfe:
                  sqlite3_str_appendf(&local_1b8,"%.18s-%s",**(undefined8 **)(pbVar31 + 0x10),
                                      sqlite3VdbeDisplayP4_encnames_rel +
                                      *(int *)(sqlite3VdbeDisplayP4_encnames_rel +
                                              (ulong)*(byte *)(*(undefined8 **)(pbVar31 + 0x10) + 1)
                                              * 4));
                }
                if ((((local_19c & 7) != 0) && (*(char *)(lVar34 + 99) == '\0')) &&
                   (*(char *)(lVar34 + 100) == '\0')) {
                  *(undefined1 *)(lVar34 + 99) = 1;
                  if (0 < *(int *)(lVar34 + 0xdc)) {
                    *(undefined4 *)(lVar34 + 400) = 1;
                  }
                  *(undefined2 *)(lVar34 + 0x19c) = 0;
                  *(int *)(lVar34 + 0x198) = *(int *)(lVar34 + 0x198) + 1;
                  if (*(long *)(lVar34 + 0x158) != 0) {
                    *(undefined4 *)(*(long *)(lVar34 + 0x158) + 0x18) = 7;
                  }
                }
                if (lStack_1b0 == 0) {
LAB_01037d1c:
                  lVar21 = lStack_1b0;
                }
                else {
                  *(undefined1 *)(lStack_1b0 + (local_1a4 >> 0x20)) = 0;
                  if (((int)local_1a4 == 0) || ((local_19c._1_1_ >> 2 & 1) != 0)) goto LAB_01037d1c;
                  lVar21 = strAccumFinishRealloc(&local_1b8);
                }
                if ((*(ushort *)(param_1 + 0xce) & 0xc) == 8) {
                  if ((*(ushort *)(lVar36 + 0x40) & 0x2400) == 0) {
                    *(long *)(lVar36 + 0x38) = (long)*(int *)(pbVar31 + 4);
                    *(undefined2 *)(lVar36 + 0x40) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0x38);
                  }
                  if ((*(ushort *)(lVar36 + 0x78) & 0x2400) == 0) {
                    *(long *)(lVar36 + 0x70) = (long)*(int *)(pbVar31 + 8);
                    *(undefined2 *)(lVar36 + 0x78) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0x70);
                  }
                  if ((*(ushort *)(lVar36 + 0xb0) & 0x2400) == 0) {
                    uVar30 = 4;
                    *(long *)(lVar36 + 0xa8) = (long)*(int *)(pbVar31 + 0xc);
                    lVar26 = 0xe0;
                    *(undefined2 *)(lVar36 + 0xb0) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0xa8);
                    uVar30 = 4;
                    lVar26 = 0xe0;
                  }
                }
                else {
                  if ((*(ushort *)(lVar36 + 0x40) & 0x2400) == 0) {
                    *(long *)(lVar36 + 0x38) = (long)iVar43;
                    *(undefined2 *)(lVar36 + 0x40) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0x38,(long)iVar43);
                  }
                  sqlite3VdbeMemSetStr
                            (lVar36 + 0x70,
                             sqlite3OpcodeName_azName_rel +
                             *(int *)(sqlite3OpcodeName_azName_rel + (ulong)*pbVar31 * 4),
                             0xffffffffffffffff,1,0);
                  if ((*(ushort *)(lVar36 + 0xb0) & 0x2400) == 0) {
                    *(long *)(lVar36 + 0xa8) = (long)*(int *)(pbVar31 + 4);
                    *(undefined2 *)(lVar36 + 0xb0) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0xa8);
                  }
                  if ((*(ushort *)(lVar36 + 0xe8) & 0x2400) == 0) {
                    *(long *)(lVar36 + 0xe0) = (long)*(int *)(pbVar31 + 8);
                    *(undefined2 *)(lVar36 + 0xe8) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0xe0);
                  }
                  if ((*(ushort *)(lVar36 + 0x120) & 0x2400) == 0) {
                    *(long *)(lVar36 + 0x118) = (long)*(int *)(pbVar31 + 0xc);
                    *(undefined2 *)(lVar36 + 0x120) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0x118);
                  }
                  if ((*(ushort *)(lVar36 + 400) & 0x2400) == 0) {
                    *(ulong *)(lVar36 + 0x188) = (ulong)*(ushort *)(pbVar31 + 2);
                    *(undefined2 *)(lVar36 + 400) = 4;
                  }
                  else {
                    vdbeReleaseAndSetInt64(lVar36 + 0x188);
                  }
                  if ((*(ushort *)(lVar36 + 0x1c8) & 0x2400) == 0) {
                    *(undefined2 *)(lVar36 + 0x1c8) = 1;
                  }
                  else {
                    vdbeMemClearExternAndSetNull(lVar36 + 0x1c0);
                  }
                  uVar30 = 8;
                  lVar26 = 0x150;
                }
                uVar10 = 1;
                sqlite3VdbeMemSetStr(lVar36 + lVar26,lVar21,0xffffffffffffffff,1,sqlite3_free);
                *(undefined2 *)(param_1 + 200) = uVar30;
                *(long *)(param_1 + 0xa8) = lVar36 + 0x38;
                cVar5 = *(char *)(lVar34 + 99);
                uVar20 = 0;
                if (cVar5 != '\0') {
                  uVar20 = 7;
                }
                *(undefined4 *)(param_1 + 0x38) = uVar20;
                if (cVar5 != '\0') goto LAB_010376ec;
                uVar10 = 100;
                goto LAB_010377c8;
              }
              param_1[0x38] = 9;
              param_1[0x39] = 0;
              param_1[0x3a] = 0;
              param_1[0x3b] = 0;
              sqlite3VdbeError(param_1,"interrupted");
              uVar10 = 1;
              goto LAB_010376ec;
            }
            cVar5 = *(char *)(lVar26 + (long)iVar43 * 0x18);
            if ((cVar5 == -0x4c) || ((0 < iVar38 && (cVar5 == '?')))) goto LAB_01037588;
            iVar43 = iVar39 + 1;
            bVar1 = iVar39 < iVar6;
            iVar38 = iVar39;
            iVar39 = iVar43;
          } while (bVar1);
        }
        uVar10 = 0x65;
        param_1[0x38] = 0;
        param_1[0x39] = 0;
        param_1[0x3a] = 0;
        param_1[0x3b] = 0;
LAB_01037560:
        *(int *)(param_1 + 0x34) = iVar39;
      }
LAB_010376ec:
      if (0 < *(long *)(param_1 + 0xc0)) {
        invokeProfileCallback(puVar40,param_1);
      }
      if (uVar10 == 0x65) {
        if (*(char *)((long)puVar40 + 0x61) != '\0') {
          iVar6 = *(int *)(puVar40 + 5);
          if (iVar6 < 1) {
            param_1[0x38] = 0;
            param_1[0x39] = 0;
            param_1[0x3a] = 0;
            param_1[0x3b] = 0;
          }
          else {
            lVar36 = 0;
            lVar34 = 0;
            iVar8 = 0;
            do {
              lVar21 = puVar40[4];
              plVar25 = (long *)((undefined8 *)(lVar21 + lVar36))[1];
              if (plVar25 != (long *)0x0) {
                plVar4 = (long *)plVar25[1];
                plVar4[1] = *plVar25;
                lVar26 = *(long *)(*plVar4 + 0x120);
                if (((lVar26 != 0) &&
                    (iVar39 = *(int *)(lVar26 + 0x18), *(undefined4 *)(lVar26 + 0x18) = 0,
                    0 < iVar39)) && (((code *)puVar40[0x2c] != (code *)0x0 && (iVar8 == 0)))) {
                  iVar8 = (*(code *)puVar40[0x2c])
                                    (puVar40[0x2d],puVar40,*(undefined8 *)(lVar21 + lVar36));
                  iVar6 = *(int *)(puVar40 + 5);
                }
              }
              lVar34 = lVar34 + 1;
              lVar36 = lVar36 + 0x20;
            } while (lVar34 < iVar6);
            *(int *)(param_1 + 0x38) = iVar8;
            if (iVar8 != 0) {
              uVar10 = 1;
              goto LAB_010377c8;
            }
          }
        }
        uVar10 = 0x65;
      }
      else if ((char)param_1[0xcc] < '\0') {
        uVar10 = sqlite3VdbeTransferError(param_1);
      }
    }
LAB_010377c8:
    *(uint *)(puVar40 + 10) = uVar10;
    if (((*(int *)(param_1 + 0x38) != 0) || (*(char *)(*(long *)param_1 + 99) != '\0')) &&
       (iVar6 = apiHandleError(), iVar6 == 7)) {
      if (0x7fffffff < (uint)(int)(char)param_1[0xcc]) {
        uVar10 = 7;
      }
      param_1[0x38] = 7;
      param_1[0x39] = 0;
      param_1[0x3a] = 0;
      param_1[0x3b] = 0;
    }
  }
  uVar10 = *(uint *)((long)puVar40 + 0x54) & uVar10;
  if (uVar10 != 0x11) {
    return uVar10;
  }
  if (iVar9 == 0x32) {
    return 0x11;
  }
  lVar34 = *(long *)param_1;
  iVar6 = *(int *)(param_1 + 0x34);
  iVar8 = sqlite3LockAndPrepare
                    (lVar34,*(undefined8 *)(param_1 + 0xf8),0xffffffff,param_1[0xcc],param_1,
                     &local_78,0);
  puVar24 = local_78;
  if (iVar8 == 0) {
    memcpyFast((____u8)&local_1b8,local_78,0x130);
    memcpyFast(puVar24,param_1,0x130);
    memcpyFast(param_1,(____const_u8)&local_1b8,0x130);
    uVar22 = *(undefined8 *)(param_1 + 8);
    uVar45 = *(undefined8 *)(puVar24 + 0x10);
    uVar44 = *(undefined8 *)(puVar24 + 8);
    *(undefined8 *)(puVar24 + 0x10) = *(undefined8 *)(param_1 + 0x10);
    *(undefined8 *)(puVar24 + 8) = uVar22;
    *(undefined8 *)(param_1 + 0x10) = uVar45;
    *(undefined8 *)(param_1 + 8) = uVar44;
    uVar22 = *(undefined8 *)(puVar24 + 0xf8);
    *(undefined8 *)(puVar24 + 0xf8) = *(undefined8 *)(param_1 + 0xf8);
    *(undefined8 *)(param_1 + 0xf8) = uVar22;
    *(undefined4 *)(param_1 + 0x11c) = *(undefined4 *)(puVar24 + 0x11c);
    param_1[0xcc] = puVar24[0xcc];
    uVar22 = *(undefined8 *)(puVar24 + 0xd8);
    uVar45 = *(undefined8 *)(puVar24 + 0xec);
    uVar44 = *(undefined8 *)(puVar24 + 0xe4);
    *(undefined8 *)(param_1 + 0xe0) = *(undefined8 *)(puVar24 + 0xe0);
    *(undefined8 *)(param_1 + 0xd8) = uVar22;
    *(undefined8 *)(param_1 + 0xec) = uVar45;
    *(undefined8 *)(param_1 + 0xe4) = uVar44;
    *(int *)(param_1 + 0xec) = *(int *)(param_1 + 0xec) + 1;
    if (0 < *(short *)(puVar24 + 0x20)) {
      lVar36 = 0;
      lVar34 = 0;
      do {
        lVar21 = *(long *)(puVar24 + 0x88);
        puVar40 = (undefined8 *)(*(long *)(param_1 + 0x88) + lVar36);
        if (((*(ushort *)(puVar40 + 1) & 0x2400) != 0) || (*(int *)(puVar40 + 4) != 0)) {
          vdbeMemClear(puVar40);
        }
        puVar16 = (undefined8 *)(lVar21 + lVar36);
        lVar34 = lVar34 + 1;
        uVar48 = puVar16[3];
        uVar47 = puVar16[2];
        uVar44 = puVar16[5];
        uVar22 = puVar16[4];
        uVar46 = puVar16[1];
        uVar45 = *puVar16;
        lVar21 = lVar21 + lVar36;
        lVar36 = lVar36 + 0x38;
        puVar40[6] = puVar16[6];
        puVar40[3] = uVar48;
        puVar40[2] = uVar47;
        puVar40[5] = uVar44;
        puVar40[4] = uVar22;
        puVar40[1] = uVar46;
        *puVar40 = uVar45;
        *(undefined2 *)(lVar21 + 8) = 1;
        *(undefined4 *)(lVar21 + 0x20) = 0;
      } while (lVar34 < *(short *)(puVar24 + 0x20));
    }
    iVar8 = *(int *)(puVar24 + 0x24);
    puVar24[0x38] = 0;
    puVar24[0x39] = 0;
    puVar24[0x3a] = 0;
    puVar24[0x3b] = 0;
    if ((iVar8 == 0x319c2973) || (iVar8 == 0x2df20da3)) {
      sqlite3VdbeReset(puVar24);
    }
    sqlite3VdbeDelete(puVar24);
    lVar34 = *(long *)param_1;
    if (0 < *(long *)(param_1 + 0xc0)) {
      invokeProfileCallback(lVar34,param_1);
    }
    iVar8 = sqlite3VdbeReset(param_1);
    param_1[0x24] = 0xa3;
    param_1[0x25] = 0xd;
    param_1[0x26] = 0xf2;
    param_1[0x27] = 0x2d;
    param_1[0x38] = 0;
    param_1[0x39] = 0;
    param_1[0x3a] = 0;
    param_1[0x3b] = 0;
    param_1[0xca] = 2;
    param_1[0xcb] = 0xff;
    param_1[0x40] = 0;
    param_1[0x41] = 0;
    param_1[0x42] = 0;
    param_1[0x43] = 0;
    param_1[0x44] = 0;
    param_1[0x45] = 0;
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    param_1[0x30] = 1;
    param_1[0x31] = 0;
    param_1[0x32] = 0;
    param_1[0x33] = 0;
    param_1[0x34] = 0xff;
    param_1[0x35] = 0xff;
    param_1[0x36] = 0xff;
    param_1[0x37] = 0xff;
    param_1[0x48] = 0;
    param_1[0x49] = 0;
    param_1[0x4a] = 0;
    param_1[0x4b] = 0;
    param_1[0x58] = 0;
    param_1[0x59] = 0;
    param_1[0x5a] = 0;
    param_1[0x5b] = 0;
    param_1[0x5c] = 0;
    param_1[0x5d] = 0;
    param_1[0x5e] = 0;
    param_1[0x5f] = 0;
    if ((iVar8 != 0) || (param_2 = 0, *(char *)(lVar34 + 99) != '\0')) {
      apiHandleError(lVar34);
      param_2 = extraout_x1_00;
    }
    iVar9 = iVar9 + 1;
    if (-1 < iVar6) {
      param_1[0xcd] = 1;
    }
    goto LAB_010371e8;
  }
  if (((iVar8 == 7) && (*(char *)(lVar34 + 99) == '\0')) && (*(char *)(lVar34 + 100) == '\0')) {
    *(undefined1 *)(lVar34 + 99) = 1;
    if (0 < *(int *)(lVar34 + 0xdc)) {
      *(undefined4 *)(lVar34 + 400) = 1;
    }
    *(undefined2 *)(lVar34 + 0x19c) = 0;
    *(int *)(lVar34 + 0x198) = *(int *)(lVar34 + 0x198) + 1;
    if (*(long *)(lVar34 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(lVar34 + 0x158) + 0x18) = 7;
    }
  }
  lVar34 = *(long *)(lVar15 + 0x188);
  if (lVar34 == 0) {
LAB_0103806c:
    pcVar33 = (c_char *)0x0;
    puVar40 = *(undefined8 **)(param_1 + 0xb0);
  }
  else if ((((*(ushort *)(lVar34 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar34 + 10) == '\x01')
          ) {
    pcVar33 = *(c_char **)(lVar34 + 0x10);
    puVar40 = *(undefined8 **)(param_1 + 0xb0);
  }
  else {
    if ((*(ushort *)(lVar34 + 8) & 1) != 0) goto LAB_0103806c;
    pcVar33 = (c_char *)valueToText(lVar34,1);
    puVar40 = *(undefined8 **)(param_1 + 0xb0);
  }
  if (puVar40 != (undefined8 *)0x0) {
    if (*(long *)(lVar15 + 0x2f8) == 0) {
      if (puVar40 < *(undefined8 **)(lVar15 + 0x1e8)) {
        if (*(undefined8 **)(lVar15 + 0x1d8) <= puVar40) {
          *puVar40 = *(undefined8 *)(lVar15 + 0x1d0);
          *(undefined8 **)(lVar15 + 0x1d0) = puVar40;
          goto LAB_01038114;
        }
        if (*(undefined8 **)(lVar15 + 0x1e0) <= puVar40) {
          *puVar40 = *(undefined8 *)(lVar15 + 0x1c0);
          *(undefined8 **)(lVar15 + 0x1c0) = puVar40;
          goto LAB_01038114;
        }
      }
      if (sqlite3Config != 0) {
        iVar9 = (*DAT_01118580)(puVar40);
        sqlite3Stat = sqlite3Stat - iVar9;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar40);
    }
    else {
      measureAllocationSize(lVar15);
    }
  }
LAB_01038114:
  if (*(char *)(lVar15 + 99) == '\0') {
    if (pcVar33 == (c_char *)0x0) {
      dest = (____u8)0x0;
    }
    else {
      uVar12 = strlen(pcVar33);
      dest = (____u8)sqlite3DbMallocRawNN(lVar15,uVar12 + 1);
      if (dest != (____u8)0x0) {
        memcpyFast(dest,pcVar33,uVar12 + 1);
      }
    }
    *(____u8 *)(param_1 + 0xb0) = dest;
    uVar10 = apiHandleError(lVar15,iVar8);
    *(uint *)(param_1 + 0x38) = uVar10;
    return uVar10;
  }
  param_1[0xb0] = 0;
  param_1[0xb1] = 0;
  param_1[0xb2] = 0;
  param_1[0xb3] = 0;
  param_1[0xb4] = 0;
  param_1[0xb5] = 0;
  param_1[0xb6] = 0;
  param_1[0xb7] = 0;
LAB_01038120:
  param_1[0x38] = 7;
  param_1[0x39] = 0;
  param_1[0x3a] = 0;
  param_1[0x3b] = 0;
  return 7;
}

