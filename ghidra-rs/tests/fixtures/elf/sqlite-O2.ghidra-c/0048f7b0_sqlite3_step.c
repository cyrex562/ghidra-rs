
uint sqlite3_step(long *param_1)

{
  byte *pbVar1;
  uint *puVar2;
  char cVar3;
  ushort uVar4;
  long lVar5;
  undefined8 *puVar6;
  long lVar7;
  uint *puVar8;
  undefined2 uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  long *plVar14;
  undefined8 uVar15;
  long lVar16;
  long lVar17;
  ulong uVar18;
  long *plVar19;
  char *pcVar20;
  long lVar21;
  long *plVar22;
  undefined8 extraout_RDX;
  undefined8 *puVar23;
  char *pcVar24;
  int iVar25;
  long lVar26;
  int iVar27;
  char *pcVar28;
  byte bVar29;
  int iVar30;
  long lVar31;
  uint uVar32;
  long in_FS_OFFSET;
  bool bVar33;
  undefined8 uStack_c0;
  int local_80;
  undefined1 local_68 [16];
  undefined8 local_58;
  uint local_50;
  ushort local_4c;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1 == (long *)0x0) {
    sqlite3_log(0x15,"API called with NULL prepared statement");
  }
  else {
    lVar5 = *param_1;
    if (lVar5 != 0) {
      *(undefined1 *)((long)param_1 + 0xcd) = 0;
      local_80 = 0x33;
LAB_0048f810:
      if (*(int *)((long)param_1 + 0x24) != 0x2df20da3) {
        sqlite3_reset(param_1);
      }
      puVar6 = (undefined8 *)*param_1;
      if (*(char *)((long)puVar6 + 99) != '\0') goto LAB_0048fc60;
      bVar29 = *(byte *)((long)param_1 + 0xce);
      if (*(int *)((long)param_1 + 0x34) < 0) {
        if ((bVar29 & 3) == 0) {
          if (*(int *)(puVar6 + 0x1a) == 0) {
            *(undefined4 *)(puVar6 + 0x32) = 0;
          }
          if ((((*(byte *)((long)puVar6 + 0x6a) & 0x82) != 0) &&
              (*(char *)((long)puVar6 + 0xc5) == '\0')) && (param_1[0x1f] != 0)) {
            sqlite3OsCurrentTimeInt64(*puVar6);
          }
          bVar29 = *(byte *)((long)param_1 + 0xce);
          *(int *)(puVar6 + 0x1a) = *(int *)(puVar6 + 0x1a) + 1;
          if (-1 < (char)bVar29) {
            *(int *)(puVar6 + 0x1b) = *(int *)(puVar6 + 0x1b) + 1;
          }
          if ((*(byte *)((long)param_1 + 0xcf) & 1) != 0) {
            *(int *)((long)puVar6 + 0xd4) = *(int *)((long)puVar6 + 0xd4) + 1;
          }
          *(undefined4 *)((long)param_1 + 0x34) = 0;
          goto LAB_0048f843;
        }
        *(undefined4 *)(param_1 + 7) = 0x11;
        if (*(char *)((long)param_1 + 0xcc) < '\0') {
          uStack_c0 = 0x4901d5;
          uVar13 = sqlite3VdbeTransferError(param_1);
          goto LAB_0048fb92;
        }
        uVar13 = *(uint *)((long)puVar6 + 0x54) & 1;
        goto LAB_0048fe3a;
      }
LAB_0048f843:
      if ((bVar29 & 0xc) == 0) {
        *(int *)((long)puVar6 + 0xdc) = *(int *)((long)puVar6 + 0xdc) + 1;
        uStack_c0 = 0x48fb5f;
        uVar13 = sqlite3VdbeExec(param_1);
        *(int *)((long)puVar6 + 0xdc) = *(int *)((long)puVar6 + 0xdc) + -1;
        if (uVar13 == 100) goto LAB_0048fb71;
        if (0 < param_1[0x18]) {
          uStack_c0 = 0x48fe7d;
          invokeProfileCallback(puVar6);
        }
        if (uVar13 != 0x65) goto LAB_0048fe82;
LAB_0048feca:
        if (*(char *)((long)puVar6 + 0x61) == '\0') {
          iVar12 = (int)param_1[7];
          uVar13 = 0x65;
          bVar33 = iVar12 != 0;
          goto LAB_0048fb7a;
        }
        lVar16 = 0;
        iVar12 = 0;
        if (*(int *)(puVar6 + 5) < 1) {
          *(undefined4 *)(param_1 + 7) = 0;
LAB_004901f8:
          bVar33 = false;
          iVar12 = 0;
          uVar13 = 0x65;
          goto LAB_0048fb7a;
        }
        do {
          puVar23 = (undefined8 *)(lVar16 * 0x20 + puVar6[4]);
          plVar22 = (long *)puVar23[1];
          if (plVar22 != (long *)0x0) {
            plVar14 = (long *)plVar22[1];
            plVar14[1] = *plVar22;
            lVar7 = *(long *)(*plVar14 + 0x120);
            if (lVar7 != 0) {
              iVar11 = *(int *)(lVar7 + 0x18);
              *(undefined4 *)(lVar7 + 0x18) = 0;
              if (((0 < iVar11) && ((code *)puVar6[0x2c] != (code *)0x0)) && (iVar12 == 0)) {
                uStack_c0 = 0x48fdd1;
                iVar12 = (*(code *)puVar6[0x2c])(puVar6[0x2d],puVar6,*puVar23,iVar11);
              }
            }
          }
          lVar16 = lVar16 + 1;
        } while ((int)lVar16 < *(int *)(puVar6 + 5));
        *(int *)(param_1 + 7) = iVar12;
        if (iVar12 == 0) goto LAB_004901f8;
        *(undefined4 *)(puVar6 + 10) = 1;
        lVar16 = *param_1;
        uVar13 = 1;
        goto LAB_0048fe10;
      }
      lVar16 = *param_1;
      lVar7 = param_1[0xe];
      lVar21 = lVar7 + 0x38;
      if ((bVar29 & 0xc) != 4) {
        uVar18 = *(ulong *)(lVar16 + 0x30);
        uStack_c0 = 0x48f886;
        releaseMemArray_part_0();
        param_1[0x15] = 0;
        if ((int)param_1[7] != 7) {
          if ((uVar18 & 0x1000000) != 0) goto LAB_0048f9d3;
          iVar12 = (int)param_1[0x13];
          lVar31 = 0;
          bVar29 = *(byte *)((long)param_1 + 0xce) & 0xc;
LAB_0048f8bd:
          plVar22 = (long *)0x0;
          uVar18 = 0;
          goto LAB_0048f8c2;
        }
LAB_0048ff8f:
        uStack_c0 = 0x48ff99;
        sqlite3OomFault(lVar16);
        if (0 < param_1[0x18]) {
          uStack_c0 = 0x48ffae;
          invokeProfileCallback(puVar6,param_1);
        }
        goto LAB_0048ff33;
      }
      uStack_c0 = 0x48f9bd;
      releaseMemArray_part_0(lVar21);
      param_1[0x15] = 0;
      if ((int)param_1[7] == 7) goto LAB_0048ff8f;
LAB_0048f9d3:
      lVar17 = param_1[0xe];
      iVar12 = (int)param_1[0x13];
      lVar31 = lVar17 + 0x1f8;
      bVar29 = *(byte *)((long)param_1 + 0xce) & 0xc;
      if ((*(byte *)(lVar17 + 0x200) & 0x10) == 0) goto LAB_0048f8bd;
      plVar22 = *(long **)(lVar17 + 0x208);
      uVar18 = (ulong)(long)*(int *)(lVar17 + 0x204) >> 3;
      iVar11 = (int)uVar18;
      uVar18 = uVar18 & 0xffffffff;
      if (0 < iVar11) {
        plVar14 = plVar22;
        do {
          lVar17 = *plVar14;
          plVar14 = plVar14 + 1;
          iVar12 = iVar12 + *(int *)(lVar17 + 8);
        } while (plVar14 != plVar22 + (ulong)(iVar11 - 1) + 1);
      }
LAB_0048f8c2:
      iVar11 = *(int *)((long)param_1 + 0x34);
      do {
        iVar30 = iVar11 + 1;
        if (iVar12 <= iVar11) {
          *(undefined4 *)(param_1 + 7) = 0;
          *(int *)((long)param_1 + 0x34) = iVar30;
          if (0 < param_1[0x18]) {
            uStack_c0 = 0x48ff8a;
            invokeProfileCallback(puVar6);
          }
          goto LAB_0048feca;
        }
        if (iVar11 < (int)param_1[0x13]) {
          lVar17 = param_1[0x12];
          iVar25 = iVar11;
        }
        else {
          plVar14 = (long *)*plVar22;
          iVar25 = iVar11 - (int)param_1[0x13];
          iVar11 = (int)plVar14[1];
          if (iVar11 <= iVar25) {
            plVar19 = plVar22;
            do {
              plVar19 = plVar19 + 1;
              plVar14 = (long *)*plVar19;
              iVar25 = iVar25 - iVar11;
              iVar11 = (int)plVar14[1];
            } while (iVar11 <= iVar25);
          }
          lVar17 = *plVar14;
        }
        if ((lVar31 != 0) && (lVar26 = lVar17 + (long)iVar25 * 0x18, *(char *)(lVar26 + 1) == -4)) {
          iVar11 = (int)uVar18;
          if (iVar11 < 1) {
            if (iVar11 != 0) goto LAB_0048f911;
          }
          else {
            iVar10 = 0;
            plVar14 = plVar22;
            do {
              if (*plVar14 == *(long *)(lVar26 + 0x10)) {
                if (iVar10 != iVar11) goto LAB_0048f911;
                break;
              }
              iVar10 = iVar10 + 1;
              plVar14 = plVar14 + 1;
            } while (iVar11 != iVar10);
          }
          iVar27 = (iVar11 + 1U) * 8;
          uStack_c0 = 0x48faf7;
          iVar10 = sqlite3VdbeMemGrow(lVar31,iVar27,iVar11 != 0);
          *(int *)(param_1 + 7) = iVar10;
          if (iVar10 != 0) {
            *(int *)((long)param_1 + 0x34) = iVar30;
            if (param_1[0x18] < 1) goto LAB_0048ff33;
            goto LAB_0048ff60;
          }
          uVar4 = *(ushort *)(lVar31 + 8);
          plVar22 = *(long **)(lVar31 + 0x10);
          iVar12 = iVar12 + *(int *)(*(long *)(lVar26 + 0x10) + 8);
          plVar22[iVar11] = *(long *)(lVar26 + 0x10);
          uVar18 = (ulong)(iVar11 + 1U);
          *(ushort *)(lVar31 + 8) = uVar4 & 0x3e40 | 0x10;
          *(int *)(lVar31 + 0xc) = iVar27;
        }
LAB_0048f911:
      } while (((bVar29 == 8) && (cVar3 = *(char *)(lVar17 + (long)iVar25 * 0x18), cVar3 != -0x4c))
              && ((iVar11 = iVar30, cVar3 != '?' || (iVar30 < 2))));
      *(int *)((long)param_1 + 0x34) = iVar30;
      if (*(int *)(lVar16 + 400) != 0) {
        *(undefined4 *)(param_1 + 7) = 9;
        uStack_c0 = 0x48ff56;
        sqlite3VdbeError(param_1,"interrupted");
        if (0 < param_1[0x18]) {
LAB_0048ff60:
          uStack_c0 = 0x48ff6b;
          invokeProfileCallback(puVar6,param_1);
        }
        goto LAB_0048ff33;
      }
      lVar31 = (long)iVar25;
      local_50 = 0;
      local_68 = (undefined1  [16])0x0;
      pbVar1 = (byte *)(lVar17 + lVar31 * 0x18);
      local_58 = 0x3b9aca0000000000;
      local_4c = 0;
      switch(pbVar1[1]) {
      case 0xef:
      case 0xfb:
        goto switchD_0048f9a8_caseD_ef;
      case 0xf0:
        pcVar28 = *(char **)(*(long *)(pbVar1 + 0x10) + 8);
        goto LAB_0049044e;
      case 0xf1:
        puVar8 = *(uint **)(pbVar1 + 0x10);
        uVar13 = *puVar8;
        if (uVar13 != 0) {
          uVar18 = 1;
          do {
            puVar2 = puVar8 + uVar18;
            uVar15 = 0x5b;
            if ((int)uVar18 != 1) {
              uVar15 = 0x2c;
            }
            uVar32 = (int)uVar18 + 1;
            uVar18 = (ulong)uVar32;
            sqlite3_str_appendf(local_68,&DAT_004b7feb,uVar15,*puVar2);
          } while (uVar32 <= uVar13);
          if (local_50 + 1 < (uint)local_58) {
            *(undefined1 *)((ulong)local_50 + local_68._8_8_) = 0x5d;
            bVar29 = (byte)local_4c & 7;
            local_50 = local_50 + 1;
            break;
          }
        }
        enlargeAndAppend(local_68,"]",1);
        bVar29 = (byte)local_4c & 7;
        break;
      case 0xf2:
        uVar15 = **(undefined8 **)(pbVar1 + 0x10);
        goto LAB_00490517;
      case 0xf3:
LAB_0049053f:
        sqlite3_str_appendf(local_68,"%.16g");
        bVar29 = (byte)local_4c & 7;
        break;
      case 0xf4:
        sqlite3_str_appendf(local_68,"vtab:%p",*(undefined8 *)(*(long *)(pbVar1 + 0x10) + 0x10));
        bVar29 = (byte)local_4c & 7;
        break;
      case 0xf5:
        puVar23 = *(undefined8 **)(pbVar1 + 0x10);
        uVar4 = *(ushort *)(puVar23 + 1);
        if ((uVar4 & 2) != 0) {
          pcVar28 = (char *)puVar23[2];
          goto LAB_00490426;
        }
        if ((uVar4 & 0x24) == 0) {
          if ((uVar4 & 8) == 0) {
            pcVar28 = "NULL";
            if ((uVar4 & 1) == 0) {
              pcVar28 = "(blob)";
            }
            goto LAB_0049042f;
          }
          goto LAB_0049053f;
        }
        uVar15 = *puVar23;
LAB_00490517:
        sqlite3_str_appendf(local_68,"%lld",uVar15);
        bVar29 = (byte)local_4c & 7;
        break;
      default:
        pcVar28 = *(char **)(pbVar1 + 0x10);
        goto LAB_00490426;
      case 0xf7:
        lVar17 = *(long *)(pbVar1 + 0x10);
        lVar26 = 0;
        sqlite3_str_appendf(local_68,&DAT_004b7fc6,*(undefined2 *)(lVar17 + 6));
        if (*(short *)(lVar17 + 6) != 0) {
          do {
            puVar23 = *(undefined8 **)(lVar17 + 0x20 + lVar26 * 8);
            pcVar28 = "";
            if (puVar23 != (undefined8 *)0x0) {
              pcVar28 = (char *)*puVar23;
              iVar12 = strcmp(pcVar28,"BINARY");
              if (iVar12 == 0) {
                pcVar28 = "B";
              }
            }
            pcVar20 = "";
            bVar29 = *(byte *)(*(long *)(lVar17 + 0x18) + lVar26);
            if ((bVar29 & 2) != 0) {
              pcVar20 = "N.";
            }
            pcVar24 = "";
            if ((bVar29 & 1) != 0) {
              pcVar24 = "-";
            }
            lVar26 = lVar26 + 1;
            sqlite3_str_appendf(local_68,",%s%s%s",pcVar24,pcVar20,pcVar28);
          } while ((int)lVar26 < (int)(uint)*(ushort *)(lVar17 + 6));
        }
        if (local_50 + 1 < (uint)local_58) {
          *(undefined1 *)((ulong)local_50 + local_68._8_8_) = 0x29;
          bVar29 = (byte)local_4c & 7;
          local_50 = local_50 + 1;
        }
        else {
          enlargeAndAppend(local_68,&DAT_004b83ba,1);
          bVar29 = (byte)local_4c & 7;
        }
        break;
      case 0xf8:
        pcVar28 = *(char **)(pbVar1 + 0x10);
LAB_0049044e:
        sqlite3_str_appendf(local_68,"%s(%d)",*(undefined8 *)(pcVar28 + 0x38),(int)*pcVar28);
        bVar29 = (byte)local_4c & 7;
        break;
      case 0xfa:
        pcVar28 = (char *)**(undefined8 **)(pbVar1 + 0x10);
LAB_00490426:
        if (pcVar28 != (char *)0x0) {
LAB_0049042f:
          sqlite3_str_appendall(local_68,pcVar28);
          bVar29 = (byte)local_4c & 7;
          break;
        }
        goto LAB_004906f6;
      case 0xfc:
        pcVar28 = "program";
        goto LAB_0049042f;
      case 0xfd:
        sqlite3_str_appendf(local_68,"%d",*(undefined4 *)(pbVar1 + 0x10));
        bVar29 = (byte)local_4c & 7;
        break;
      case 0xfe:
        sqlite3_str_appendf(local_68,"%.18s-%s",**(undefined8 **)(pbVar1 + 0x10),
                            *(undefined8 *)
                             (&encnames_26 +
                             (ulong)*(byte *)(*(undefined8 **)(pbVar1 + 0x10) + 1) * 8));
        bVar29 = (byte)local_4c & 7;
      }
      if (bVar29 != 0) {
        sqlite3OomFault(lVar16);
      }
switchD_0048f9a8_caseD_ef:
      if (local_68._8_8_ == 0) {
LAB_004906f6:
        lVar17 = 0;
      }
      else {
        *(undefined1 *)(local_68._8_8_ + (ulong)local_50) = 0;
        if ((local_58._4_4_ == 0) || ((local_4c & 0x400) != 0)) {
          lVar17 = local_68._8_8_;
        }
        else {
          lVar17 = strAccumFinishRealloc(local_68);
        }
      }
      if ((*(byte *)((long)param_1 + 0xce) & 0xc) == 8) {
        if ((*(ushort *)(lVar7 + 0x40) & 0x2400) == 0) {
          *(long *)(lVar7 + 0x38) = (long)*(int *)(pbVar1 + 4);
          *(undefined2 *)(lVar7 + 0x40) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar21);
        }
        if ((*(byte *)(lVar7 + 0x79) & 0x24) == 0) {
          *(long *)(lVar7 + 0x70) = (long)*(int *)(pbVar1 + 8);
          *(undefined2 *)(lVar7 + 0x78) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar7 + 0x70);
        }
        if ((*(byte *)(lVar7 + 0xb1) & 0x24) == 0) {
          *(long *)(lVar7 + 0xa8) = (long)*(int *)(pbVar1 + 0xc);
          *(undefined2 *)(lVar7 + 0xb0) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar7 + 0xa8);
        }
        uStack_c0 = 0x49032a;
        sqlite3VdbeMemSetStr(lVar7 + 0xe0,lVar17,0xffffffffffffffff,1,sqlite3_free);
        uVar9 = 4;
      }
      else {
        if ((*(ushort *)(lVar7 + 0x40) & 0x2400) == 0) {
          *(long *)(lVar7 + 0x38) = lVar31;
          *(undefined2 *)(lVar7 + 0x40) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar21,lVar31);
        }
        sqlite3VdbeMemSetStr(lVar7 + 0x70,(&azName_25)[*pbVar1],0xffffffffffffffff,1,0);
        if ((*(byte *)(lVar7 + 0xb1) & 0x24) == 0) {
          *(long *)(lVar7 + 0xa8) = (long)*(int *)(pbVar1 + 4);
          *(undefined2 *)(lVar7 + 0xb0) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar7 + 0xa8);
        }
        if ((*(byte *)(lVar7 + 0xe9) & 0x24) == 0) {
          *(long *)(lVar7 + 0xe0) = (long)*(int *)(pbVar1 + 8);
          *(undefined2 *)(lVar7 + 0xe8) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar7 + 0xe0);
        }
        if ((*(byte *)(lVar7 + 0x121) & 0x24) == 0) {
          *(long *)(lVar7 + 0x118) = (long)*(int *)(pbVar1 + 0xc);
          *(undefined2 *)(lVar7 + 0x120) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(lVar7 + 0x118);
        }
        if ((*(byte *)(lVar7 + 0x191) & 0x24) == 0) {
          *(ulong *)(lVar7 + 0x188) = (ulong)*(ushort *)(pbVar1 + 2);
          *(undefined2 *)(lVar7 + 400) = 4;
          if ((*(byte *)(lVar7 + 0x1c9) & 0x24) == 0) goto LAB_00490147;
LAB_00490380:
          vdbeMemClearExternAndSetNull(lVar7 + 0x1c0);
        }
        else {
          vdbeReleaseAndSetInt64(lVar7 + 0x188);
          if ((*(byte *)(lVar7 + 0x1c9) & 0x24) != 0) goto LAB_00490380;
LAB_00490147:
          *(undefined2 *)(lVar7 + 0x1c8) = 1;
        }
        uStack_c0 = 0x49017f;
        sqlite3VdbeMemSetStr(lVar7 + 0x150,lVar17,0xffffffffffffffff,1,sqlite3_free);
        uVar9 = 8;
      }
      *(undefined2 *)(param_1 + 0x19) = uVar9;
      param_1[0x15] = lVar21;
      if (*(char *)(lVar16 + 99) == '\0') {
        *(undefined4 *)(param_1 + 7) = 0;
        bVar33 = false;
        iVar12 = 0;
        uVar13 = 100;
      }
      else {
        *(undefined4 *)(param_1 + 7) = 7;
        if (0 < param_1[0x18]) {
          uStack_c0 = 0x4901c8;
          invokeProfileCallback(puVar6,param_1);
        }
LAB_0048ff33:
        uVar13 = 1;
LAB_0048fe82:
        if (*(char *)((long)param_1 + 0xcc) < '\0') {
          uStack_c0 = 0x48fe98;
          uVar13 = sqlite3VdbeTransferError(param_1);
        }
LAB_0048fb71:
        iVar12 = (int)param_1[7];
        bVar33 = iVar12 != 0;
      }
LAB_0048fb7a:
      lVar16 = *param_1;
      *(uint *)(puVar6 + 10) = uVar13;
      if ((*(char *)(lVar16 + 99) != '\0') || (bVar33)) {
LAB_0048fe10:
        uStack_c0 = 0x48fe15;
        iVar12 = apiHandleError(lVar16,iVar12);
        if ((iVar12 == 7) &&
           (*(undefined4 *)(param_1 + 7) = 7, *(char *)((long)param_1 + 0xcc) < '\0')) {
          uVar13 = *(uint *)((long)puVar6 + 0x54) & 7;
          goto LAB_0048fe3a;
        }
      }
LAB_0048fb92:
      uVar13 = uVar13 & *(uint *)((long)puVar6 + 0x54);
      if ((uVar13 != 0x11) || (local_80 = local_80 + -1, local_80 == 0)) goto LAB_0048fe3a;
      lVar16 = *param_1;
      iVar12 = *(int *)((long)param_1 + 0x34);
      iVar11 = sqlite3LockAndPrepare
                         (lVar16,param_1[0x1f],0xffffffff,*(undefined1 *)((long)param_1 + 0xcc),
                          param_1,local_68);
      if (iVar11 == 0) {
        uVar15 = local_68._0_8_;
        sqlite3VdbeSwap(local_68._0_8_,param_1,extraout_RDX,0);
        sqlite3TransferBindings_isra_0(uVar15);
        *(undefined4 *)(uVar15 + 0x38) = 0;
        if ((*(int *)(uVar15 + 0x24) == 0x2df20da3) || (*(int *)(uVar15 + 0x24) == 0x319c2973)) {
          sqlite3VdbeReset(uVar15);
        }
        sqlite3VdbeDelete(uVar15);
        sqlite3_reset(param_1);
        if (-1 < iVar12) {
          *(undefined1 *)((long)param_1 + 0xcd) = 1;
        }
        goto LAB_0048f810;
      }
      if (iVar11 == 7) {
        sqlite3OomFault(lVar16,uStack_c0);
      }
      lVar16 = *(long *)(lVar5 + 0x188);
      uVar15 = 0;
      if (lVar16 != 0) {
        if (((~*(ushort *)(lVar16 + 8) & 0x202) == 0) && (*(char *)(lVar16 + 10) == '\x01')) {
          uVar15 = *(undefined8 *)(lVar16 + 0x10);
        }
        else if ((*(ushort *)(lVar16 + 8) & 1) == 0) {
          uVar15 = valueToText(lVar16,1);
        }
        else {
          uVar15 = 0;
        }
      }
      if (param_1[0x16] != 0) {
        sqlite3DbFreeNN(lVar5);
      }
      if (*(char *)(lVar5 + 99) == '\0') {
        lVar16 = sqlite3DbStrDup(lVar5,uVar15);
        param_1[0x16] = lVar16;
        uVar13 = apiHandleError(lVar5,iVar11);
        *(uint *)(param_1 + 7) = uVar13;
      }
      else {
        param_1[0x16] = 0;
LAB_0048fc60:
        *(undefined4 *)(param_1 + 7) = 7;
        uVar13 = 7;
      }
      goto LAB_0048fe3a;
    }
    sqlite3_log(0x15,"API called with finalized prepared statement");
  }
  uVar13 = 0x15;
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x14ccd,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_0048fe3a:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar13;
}

