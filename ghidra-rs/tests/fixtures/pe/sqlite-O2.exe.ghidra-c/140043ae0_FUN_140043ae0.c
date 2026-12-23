
uint FUN_140043ae0(longlong *param_1,ulonglong param_2,ulonglong *param_3,longlong *param_4)

{
  ushort *puVar1;
  longlong **pplVar2;
  char cVar3;
  char cVar4;
  char cVar5;
  longlong lVar6;
  undefined8 *puVar7;
  longlong *plVar8;
  int iVar9;
  undefined8 uVar10;
  uint *puVar11;
  ulonglong uVar12;
  double *pdVar13;
  ulonglong uVar14;
  uint *puVar15;
  int iVar16;
  uint uVar17;
  longlong lVar18;
  longlong lVar19;
  char *pcVar20;
  code *pcVar21;
  longlong **pplVar22;
  uint uVar23;
  uint *puVar24;
  longlong lVar25;
  longlong lVar26;
  byte bVar27;
  uint uVar28;
  char *local_c8;
  char *local_c0;
  char *local_b8;
  undefined *local_b0;
  char *local_a8;
  undefined8 local_a0;
  longlong *local_90;
  ulonglong *local_88;
  int local_80;
  uint local_7c;
  undefined4 local_78;
  undefined8 local_74;
  longlong local_68;
  longlong local_60;
  uint local_58;
  uint local_54;
  uint *local_50;
  char local_41;
  
  iVar16 = (int)param_2;
  uVar28 = *(uint *)((longlong)param_1 + 0x2c);
  *(undefined1 *)((longlong)param_1 + 0xc5) = 1;
  local_c8 = "table";
  local_c0 = "sqlite_master";
  if (iVar16 == 1) {
    local_c0 = "sqlite_temp_master";
  }
  local_b0 = &DAT_1400ff6a3;
  local_a8 = "CREATE TABLE x(type text,name text,tbl_name text,rootpage int,sql text)";
  local_a0 = 0;
  local_7c = 0;
  local_78 = SUB84(param_4,0);
  local_74 = 0;
  local_b8 = local_c0;
  local_90 = param_1;
  local_88 = param_3;
  local_80 = iVar16;
  FUN_1400441a0((longlong *)&local_90,param_2,(longlong *)&local_c8);
  *(uint *)((longlong)param_1 + 0x2c) = *(uint *)((longlong)param_1 + 0x2c) & (uVar28 | 0xffffffbf);
  uVar28 = local_7c;
  if (local_7c == 0) {
    lVar18 = param_1[4];
    lVar19 = (longlong)iVar16 * 0x20;
    puVar15 = *(uint **)(lVar18 + 8 + lVar19);
    if (puVar15 == (uint *)0x0) {
      puVar1 = (ushort *)(*(longlong *)(lVar18 + 0x38) + 0x72);
      *puVar1 = *puVar1 | 1;
      uVar28 = 0;
      goto LAB_140043d6a;
    }
    uVar10 = *(undefined8 *)puVar15;
    lVar25 = *(longlong *)(puVar15 + 2);
    *(undefined8 *)(lVar25 + 8) = uVar10;
    local_41 = (char)puVar15[4];
    if (local_41 == '\0') {
      uVar14 = FUN_14000ae00(puVar15,0,(uint *)0x0,param_4);
      uVar28 = (uint)uVar14;
      if ((int)uVar28 < 0x65) {
        if (uVar28 == 0) {
          puVar7 = *(undefined8 **)(lVar19 + lVar18 + 8);
          uVar10 = *puVar7;
          lVar25 = puVar7[1];
          goto LAB_140043ca3;
        }
        if (uVar28 == 100) {
          pcVar20 = "another row available";
        }
        else {
LAB_140043e0a:
          uVar23 = uVar28 & 0xff;
          pcVar20 = "unknown error";
          if ((uVar23 < 0x1d) && ((0x1410004UL >> ((ulonglong)uVar23 & 0x3f) & 1) == 0)) {
            pcVar20 = (&PTR_s_not_an_error_1401084f0)[uVar23];
          }
        }
      }
      else if (uVar28 == 0x65) {
        pcVar20 = "no more rows available";
      }
      else {
        if (uVar28 != 0x204) goto LAB_140043e0a;
        pcVar20 = "abort due to ROLLBACK";
      }
      FUN_14004ddd0(param_3,(longlong)param_1,(undefined8 *)pcVar20);
      goto LAB_140043b94;
    }
LAB_140043ca3:
    lVar26 = lVar19 + lVar18;
    lVar6 = *(longlong *)(*(longlong *)(lVar25 + 0x18) + 0x50);
    *(undefined8 *)(lVar25 + 8) = uVar10;
    puVar15 = *(uint **)(lVar26 + 0x18);
    if ((*(byte *)((longlong)param_1 + 0x33) & 2) == 0) {
      uVar28 = *(uint *)(lVar6 + 0x2c);
      uVar23 = *(uint *)(lVar6 + 0x30);
      uVar28 = uVar28 >> 0x18 | (uVar28 & 0xff0000) >> 8 | (uVar28 & 0xff00) << 8 | uVar28 << 0x18;
      uVar23 = uVar23 >> 0x18 | (uVar23 & 0xff0000) >> 8 | (uVar23 & 0xff00) << 8 | uVar23 << 0x18;
      bVar27 = *(byte *)(lVar6 + 0x3b);
      cVar3 = *(char *)(lVar6 + 0x39);
      cVar4 = *(char *)(lVar6 + 0x38);
      cVar5 = *(char *)(lVar6 + 0x3a);
      uVar17 = *(uint *)(lVar6 + 0x28);
      *puVar15 = uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 | uVar17 << 0x18
      ;
      if ((cVar5 == '\0' && (cVar4 == '\0' && cVar3 == '\0')) && bVar27 == 0) {
        pplVar22 = (longlong **)(ulonglong)*(byte *)(param_1 + 0xc);
        goto LAB_140043f12;
      }
      if ((iVar16 == 0) && ((*(byte *)((longlong)param_1 + 0x2c) & 0x40) == 0)) {
        pplVar22 = (longlong **)0x1;
        if ((bVar27 & 3) != 0) {
          pplVar22 = (longlong **)((ulonglong)bVar27 & 0xffffffffffffff03);
        }
        *(char *)(param_1 + 0xc) = (char)pplVar22;
        puVar24 = (uint *)(param_1 + 0x4d);
        if (param_1[0x4f] == 0) {
          puVar11 = (uint *)((longlong)param_1 + 0x26c);
        }
        else {
          puVar24 = (uint *)(param_1[0x4f] + (0x2eb35835U % (ulonglong)*puVar24) * 0x10);
          puVar11 = puVar24;
        }
        uVar17 = *puVar11;
        puVar11 = (uint *)&DAT_14011eb38;
        if (uVar17 != 0) {
          local_50 = puVar24 + 2;
LAB_140043e8e:
          local_50 = *(uint **)local_50;
          uVar17 = uVar17 - 1;
          lVar25 = 0;
          do {
            bVar27 = *(byte *)(*(longlong *)(local_50 + 6) + lVar25);
            local_68 = lVar18;
            local_60 = lVar26;
            local_54 = uVar17;
            if (bVar27 == "BINARY"[lVar25]) {
              if ((ulonglong)bVar27 == 0) {
                puVar11 = local_50;
                break;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"BINARY"[lVar25]])
            goto LAB_140043eca;
            lVar25 = lVar25 + 1;
          } while( true );
        }
        goto LAB_140043ef2;
      }
      pplVar22 = (longlong **)(ulonglong)*(byte *)(param_1 + 0xc);
      if ((bVar27 & 3) == *(byte *)(param_1 + 0xc)) goto LAB_140043f12;
      pcVar20 = "attached databases must use the same text encoding as main database";
LAB_140043fd3:
      FUN_14004ddd0(param_3,(longlong)param_1,(undefined8 *)pcVar20);
      uVar28 = 1;
      cVar3 = local_41;
    }
    else {
      *puVar15 = 0;
      uVar23 = 0;
      uVar28 = 0;
      pplVar22 = (longlong **)(ulonglong)*(byte *)(param_1 + 0xc);
LAB_140043f12:
      *(char *)((longlong)puVar15 + 0x71) = (char)pplVar22;
      if (puVar15[0x1d] == 0) {
        local_50 = (uint *)CONCAT44(local_50._4_4_,uVar28);
        uVar28 = 0x7fffffff;
        if (!SBORROW4(0,uVar23)) {
          uVar28 = -uVar23;
        }
        if (-1 < (int)uVar23) {
          uVar28 = uVar23;
        }
        uVar23 = 0xfffff830;
        if (uVar28 != 0) {
          uVar23 = uVar28;
        }
        puVar15[0x1d] = uVar23;
        plVar8 = (longlong *)(*(longlong **)(lVar26 + 8))[1];
        plVar8[1] = **(longlong **)(lVar26 + 8);
        pplVar22 = *(longlong ***)(*plVar8 + 0x118);
        *(uint *)((longlong)pplVar22 + 0x1c) = uVar23;
        pplVar2 = pplVar22 + 8;
        uVar14 = (ulonglong)uVar28;
        if ((int)uVar23 < 0) {
          uVar12 = (longlong)(int)uVar23 * -0x400;
          pplVar22 = (longlong **)
                     ((longlong)*(int *)(pplVar22 + 5) +
                     (longlong)*(int *)((longlong)pplVar22 + 0x24));
          if ((uVar12 | (ulonglong)pplVar22) >> 0x20 == 0) {
            uVar12 = (uVar12 & 0xffffffff) / ((ulonglong)pplVar22 & 0xffffffff);
          }
          else {
            uVar12 = (longlong)uVar12 / (longlong)pplVar22;
          }
          uVar14 = 1000000000;
          if ((longlong)uVar12 < 1000000000) {
            uVar14 = uVar12;
          }
        }
        (*DAT_14011caf8)(*pplVar2,uVar14);
        puVar15 = *(uint **)(lVar26 + 0x18);
        uVar28 = (uint)local_50;
      }
      bVar27 = (byte)uVar28;
      *(byte *)(puVar15 + 0x1c) = bVar27;
      if (bVar27 == 0) {
        *(undefined1 *)(puVar15 + 0x1c) = 1;
      }
      else if (4 < bVar27) {
        pcVar20 = "unsupported file format";
        goto LAB_140043fd3;
      }
      if ((iVar16 == 0) && (3 < (int)uVar28)) {
        *(byte *)(param_1 + 6) = *(byte *)(param_1 + 6) & 0xfd;
      }
      local_74 = CONCAT44(*(undefined4 *)(*(longlong *)(*(longlong *)(lVar26 + 8) + 8) + 0x40),
                          (undefined4)local_74);
      pdVar13 = (double *)FUN_140011980();
      lVar25 = param_1[0x3f];
      param_1[0x3f] = 0;
      pcVar21 = FUN_1400441a0;
      pplVar22 = &local_90;
      uVar28 = FUN_1400134a0(param_1,pdVar13,(double *)FUN_1400441a0,(double *)pplVar22,
                             (undefined8 *)0x0);
      param_1[0x3f] = lVar25;
      if (uVar28 == 0) {
        uVar28 = local_7c;
      }
      if (pdVar13 != (double *)0x0) {
        if (param_1[0x60] == 0) {
          if (pdVar13 < (double *)param_1[0x3e]) {
            if (pdVar13 < (double *)param_1[0x3c]) {
              if (pdVar13 < (double *)param_1[0x3d]) goto LAB_1400440b0;
              *pdVar13 = (double)param_1[0x39];
              param_1[0x39] = (longlong)pdVar13;
            }
            else {
              *pdVar13 = (double)param_1[0x3b];
              param_1[0x3b] = (longlong)pdVar13;
            }
          }
          else {
LAB_1400440b0:
            if (DAT_14011ca28 != 0) {
              iVar9 = (*DAT_14011ca60)(pdVar13);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(pdVar13);
          }
        }
        else {
          FUN_14001cf80((longlong)param_1,(ulonglong)pdVar13);
        }
      }
      if (uVar28 == 0) {
        FUN_1400444b0(param_1,iVar16);
        if (*(char *)((longlong)param_1 + 99) != '\0') goto LAB_14004412d;
LAB_140044178:
        puVar1 = (ushort *)(*(longlong *)(param_1[4] + 0x18 + lVar19) + 0x72);
        *puVar1 = *puVar1 | 1;
        uVar28 = 0;
        pcVar20 = (char *)pcVar21;
        cVar3 = local_41;
      }
      else if (*(char *)((longlong)param_1 + 99) == '\0') {
        pcVar20 = (char *)pcVar21;
        cVar3 = local_41;
        if ((*(byte *)((longlong)param_1 + 0x33) & 8) != 0) goto LAB_140044178;
      }
      else {
LAB_14004412d:
        cVar3 = local_41;
        FUN_14000b960((longlong)param_1);
        lVar18 = param_1[4];
        uVar28 = 7;
        pcVar20 = (char *)pcVar21;
      }
    }
    if (cVar3 == '\0') {
      plVar8 = *(longlong **)(lVar18 + 8 + lVar19);
      *(longlong *)(plVar8[1] + 8) = *plVar8;
      uVar14 = FUN_14000c080(plVar8,(char *)0x0,pcVar20,(longlong *)pplVar22);
      if ((int)uVar14 == 0) {
        FUN_14000bf60(plVar8,0);
      }
    }
  }
LAB_140043b94:
  if (uVar28 != 0) {
    if ((((uVar28 == 0xc0a) || (uVar28 == 7)) && (*(char *)((longlong)param_1 + 99) == '\0')) &&
       (*(char *)((longlong)param_1 + 100) == '\0')) {
      *(undefined1 *)((longlong)param_1 + 99) = 1;
      if (0 < *(int *)((longlong)param_1 + 0xe4)) {
        *(undefined4 *)(param_1 + 0x33) = 1;
      }
      *(int *)(param_1 + 0x34) = (int)param_1[0x34] + 1;
      *(undefined2 *)((longlong)param_1 + 0x1a4) = 0;
      if (param_1[0x2c] != 0) {
        *(undefined4 *)(param_1[0x2c] + 0x18) = 7;
      }
    }
    if (-1 < iVar16) {
      lVar18 = param_1[4];
      puVar1 = (ushort *)(*(longlong *)(lVar18 + 0x18 + (param_2 & 0xffffffff) * 0x20) + 0x72);
      *puVar1 = *puVar1 | 8;
      puVar1 = (ushort *)(*(longlong *)(lVar18 + 0x38) + 0x72);
      *puVar1 = *puVar1 | 8;
      *(byte *)((longlong)param_1 + 0x2c) = *(byte *)((longlong)param_1 + 0x2c) & 0xef;
    }
    if (((int)param_1[9] == 0) && (iVar16 = (int)param_1[5], 0 < iVar16)) {
      lVar19 = 0x18;
      lVar18 = 0;
      do {
        if ((*(byte *)(*(longlong *)(param_1[4] + lVar19) + 0x72) & 8) != 0) {
          FUN_1400437e0(*(longlong *)(param_1[4] + lVar19));
          iVar16 = (int)param_1[5];
        }
        lVar18 = lVar18 + 1;
        lVar19 = lVar19 + 0x20;
      } while (lVar18 < iVar16);
    }
  }
LAB_140043d6a:
  *(undefined1 *)((longlong)param_1 + 0xc5) = 0;
  return uVar28;
LAB_140043eca:
  if (uVar17 == 0) goto code_r0x000140043ed9;
  goto LAB_140043e8e;
code_r0x000140043ed9:
  puVar11 = (uint *)&DAT_14011eb38;
LAB_140043ef2:
  lVar25 = *(longlong *)(puVar11 + 4) + -0x28 + (longlong)pplVar22 * 0x28;
  if (*(longlong *)(puVar11 + 4) == 0) {
    lVar25 = 0;
  }
  param_1[2] = lVar25;
  local_58 = uVar23;
  goto LAB_140043f12;
}

