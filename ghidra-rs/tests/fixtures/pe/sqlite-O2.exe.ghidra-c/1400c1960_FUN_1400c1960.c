
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8
FUN_1400c1960(uint *param_1,uint *param_2,uint *param_3,longlong *param_4,undefined8 *param_5,
             undefined8 *param_6)

{
  byte bVar1;
  byte bVar2;
  longlong *plVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  undefined8 uVar7;
  undefined4 *puVar8;
  undefined8 *puVar9;
  byte bVar10;
  ushort uVar11;
  uint uVar12;
  ulonglong uVar13;
  uint *puVar14;
  ulonglong uVar15;
  double dVar16;
  uint *puVar17;
  undefined **ppuVar18;
  uint uVar19;
  int iVar20;
  uint *puVar21;
  longlong *plVar22;
  char *pcVar23;
  uint *puVar24;
  uint *puVar25;
  uint *puVar26;
  longlong lVar27;
  longlong lVar28;
  undefined1 auVar29 [16];
  longlong lVar30;
  undefined1 auVar31 [11];
  undefined1 auVar32 [12];
  char cVar48;
  undefined1 auVar33 [13];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar42 [16];
  undefined1 auVar41 [16];
  undefined1 auVar40 [16];
  undefined1 auVar39 [16];
  undefined1 auVar38 [16];
  undefined1 auVar37 [16];
  undefined1 auVar36 [16];
  undefined1 auVar35 [16];
  undefined1 auVar34 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar49 [11];
  undefined1 auVar50 [12];
  undefined1 auVar51 [13];
  undefined1 auVar62 [16];
  undefined1 auVar63 [16];
  undefined1 auVar61 [16];
  undefined1 auVar60 [16];
  undefined1 auVar59 [16];
  undefined1 auVar58 [16];
  undefined1 auVar57 [16];
  undefined1 auVar56 [16];
  undefined1 auVar55 [16];
  undefined1 auVar54 [16];
  undefined1 auVar53 [16];
  undefined1 auVar52 [16];
  uint local_58;
  uint local_54;
  uint *local_48;
  
  uVar19 = *param_3;
  puVar17 = param_2;
  puVar21 = param_3;
  plVar22 = param_4;
  if (param_2 == (uint *)0x0) {
    uVar4 = 0;
    puVar14 = param_1;
  }
  else {
    puVar14 = param_2;
    uVar4 = FUN_1400d1d60((longlong)param_2);
    uVar4 = uVar4 & 0x3fffffff;
  }
  bVar10 = DAT_14011ca2e != '\0' | (byte)uVar19 >> 6;
  uVar13 = CONCAT71((int7)((ulonglong)puVar14 >> 8),bVar10);
  if (((4 < uVar4 & bVar10) != 1) ||
     (uVar12 = (byte)param_2[1] ^ 0x3a | *param_2 ^ 0x656c6966, uVar13 = (ulonglong)uVar12,
     uVar12 != 0)) {
    uVar7 = FUN_1400020d0(uVar13,puVar17,(longlong *)puVar21,(longlong)plVar22);
    if ((int)uVar7 != 0) {
      return 7;
    }
    puVar14 = (uint *)(ulonglong)(uVar4 + 8);
    puVar8 = (undefined4 *)FUN_140002c10((longlong)puVar14);
    if (puVar8 == (undefined4 *)0x0) {
      return 7;
    }
    *puVar8 = 0;
    puVar25 = puVar8 + 1;
    if (uVar4 == 0) {
      puVar24 = (uint *)0x0;
    }
    else {
      puVar24 = (uint *)(ulonglong)uVar4;
      puVar14 = puVar25;
      puVar21 = puVar24;
      FUN_1400d2d90((undefined8 *)puVar25,(undefined8 *)param_2,(ulonglong)puVar24);
      puVar17 = param_2;
    }
    *(undefined4 *)((longlong)puVar25 + (longlong)puVar24) = 0;
    uVar19 = uVar19 & 0xffffffbf;
    goto LAB_1400c1b69;
  }
  uVar13 = (ulonglong)(uVar4 & 0xfffffffc);
  auVar29 = ZEXT416(uVar4 + 8);
  lVar27 = 0;
  lVar28 = 0;
  uVar15 = 0;
  do {
    uVar11 = *(ushort *)((longlong)param_2 + uVar15 + 2);
    auVar45[0] = -((char)*(undefined2 *)((longlong)param_2 + uVar15) == '&');
    cVar48 = -((char)((ushort)*(undefined2 *)((longlong)param_2 + uVar15) >> 8) == '&');
    auVar39._0_9_ = CONCAT18(0xff,0xff00000000000000);
    auVar31._0_10_ = CONCAT19(0xff,auVar39._0_9_);
    auVar31[10] = 0xff;
    auVar32[0xb] = 0xff;
    auVar32._0_11_ = auVar31;
    auVar33[0xc] = 0xff;
    auVar33._0_12_ = auVar32;
    auVar44[0xd] = 0xff;
    auVar44._0_13_ = auVar33;
    auVar44[0xe] = 0xff;
    auVar44[0xf] = 0xff;
    auVar43._14_2_ = auVar44._14_2_;
    auVar43[0xd] = 0xff;
    auVar43._0_13_ = auVar33;
    auVar42._13_3_ = auVar43._13_3_;
    auVar42[0xc] = 0xff;
    auVar42._0_12_ = auVar32;
    auVar41._12_4_ = auVar42._12_4_;
    auVar41[0xb] = 0xff;
    auVar41._0_11_ = auVar31;
    auVar40._11_5_ = auVar41._11_5_;
    auVar40[10] = 0xff;
    auVar40._0_10_ = auVar31._0_10_;
    auVar39._10_6_ = auVar40._10_6_;
    auVar39[9] = 0xff;
    auVar38._9_7_ = auVar39._9_7_;
    auVar38[8] = 0xff;
    auVar38._0_8_ = 0xff00000000000000;
    auVar37._8_8_ = auVar38._8_8_;
    auVar37._0_8_ = 0xff00000000000000;
    auVar36._7_9_ = auVar37._7_9_;
    auVar36._0_7_ = 0xff000000000000;
    auVar35._6_10_ = auVar36._6_10_;
    auVar35._0_6_ = 0xff0000000000;
    auVar34._5_11_ = auVar35._5_11_;
    auVar34._0_5_ = 0xff00000000;
    auVar45._4_12_ = auVar34._4_12_;
    auVar45[3] = cVar48;
    auVar45[2] = cVar48;
    auVar45[1] = auVar45[0];
    auVar45 = pshuflw(auVar45,auVar45,0xd4);
    auVar46._12_4_ = auVar45._12_4_;
    auVar46._0_8_ = auVar45._0_8_;
    auVar46._8_4_ = auVar45._4_4_;
    auVar46 = auVar46 & _DAT_1400fcca0;
    lVar30 = auVar29._8_8_;
    auVar29._0_8_ = auVar29._0_8_ + auVar46._0_8_;
    auVar29._8_8_ = lVar30 + auVar46._8_8_;
    auVar52[0] = -((char)uVar11 == '&');
    cVar48 = -((char)(uVar11 >> 8) == '&');
    auVar58._0_9_ = CONCAT18(0xff,0xff00000000000000);
    auVar49._0_10_ = CONCAT19(0xff,auVar58._0_9_);
    auVar49[10] = 0xff;
    auVar50[0xb] = 0xff;
    auVar50._0_11_ = auVar49;
    auVar51[0xc] = 0xff;
    auVar51._0_12_ = auVar50;
    auVar63[0xd] = 0xff;
    auVar63._0_13_ = auVar51;
    auVar63[0xe] = 0xff;
    auVar63[0xf] = 0xff;
    auVar62._14_2_ = auVar63._14_2_;
    auVar62[0xd] = 0xff;
    auVar62._0_13_ = auVar51;
    auVar61._13_3_ = auVar62._13_3_;
    auVar61[0xc] = 0xff;
    auVar61._0_12_ = auVar50;
    auVar60._12_4_ = auVar61._12_4_;
    auVar60[0xb] = 0xff;
    auVar60._0_11_ = auVar49;
    auVar59._11_5_ = auVar60._11_5_;
    auVar59[10] = 0xff;
    auVar59._0_10_ = auVar49._0_10_;
    auVar58._10_6_ = auVar59._10_6_;
    auVar58[9] = 0xff;
    auVar57._9_7_ = auVar58._9_7_;
    auVar57[8] = 0xff;
    auVar57._0_8_ = 0xff00000000000000;
    auVar56._8_8_ = auVar57._8_8_;
    auVar56._0_8_ = 0xff00000000000000;
    auVar55._7_9_ = auVar56._7_9_;
    auVar55._0_7_ = 0xff000000000000;
    auVar54._6_10_ = auVar55._6_10_;
    auVar54._0_6_ = 0xff0000000000;
    auVar53._5_11_ = auVar54._5_11_;
    auVar53._0_5_ = 0xff00000000;
    auVar52._4_12_ = auVar53._4_12_;
    auVar52[3] = cVar48;
    auVar52[2] = cVar48;
    auVar52[1] = auVar52[0];
    auVar45 = pshuflw(auVar46,auVar52,0xd4);
    auVar47._12_4_ = auVar45._12_4_;
    auVar47._0_8_ = auVar45._0_8_;
    auVar47._8_4_ = auVar45._4_4_;
    lVar27 = lVar27 + SUB168(auVar47 & _DAT_1400fcca0,0);
    lVar28 = lVar28 + SUB168(auVar47 & _DAT_1400fcca0,8);
    uVar15 = uVar15 + 4;
  } while (uVar13 != uVar15);
  lVar27 = lVar28 + auVar29._8_8_ + lVar27 + auVar29._0_8_;
  if ((uVar4 & 0xfffffffc) != uVar4) {
    do {
      uVar15 = (ulonglong)(*(char *)((longlong)param_2 + uVar13) == '&');
      lVar27 = lVar27 + uVar15;
      uVar13 = uVar13 + 1;
    } while (uVar4 != uVar13);
  }
  uVar7 = FUN_1400020d0(uVar13,uVar15,(longlong *)(ulonglong)uVar11,(longlong)plVar22);
  if ((int)uVar7 != 0) {
    return 7;
  }
  puVar8 = (undefined4 *)FUN_140002c10(lVar27);
  if (puVar8 == (undefined4 *)0x0) {
    return 7;
  }
  uVar19 = uVar19 | 0x40;
  *puVar8 = 0;
  puVar25 = puVar8 + 1;
  plVar3 = (longlong *)0x5;
  if ((*(char *)((longlong)param_2 + 5) != '/') || (*(char *)((longlong)param_2 + 6) != '/')) {
LAB_1400c1cba:
    plVar22 = plVar3;
    puVar21 = (uint *)0x0;
    puVar17 = (uint *)0x0;
    do {
      iVar5 = (int)puVar17;
      lVar27 = (longlong)iVar5;
      plVar22 = (longlong *)((ulonglong)plVar22 & 0xffffffff);
LAB_1400c1cd0:
      uVar4 = (uint)plVar22;
      bVar10 = *(byte *)((longlong)param_2 + (longlong)(int)uVar4);
      iVar20 = (int)puVar21;
      if ((bVar10 == 0) || (bVar10 == 0x23)) {
        if (iVar20 == 1) {
          *(undefined1 *)((longlong)puVar25 + lVar27) = 0;
          lVar27 = (longlong)(iVar5 + 1);
        }
        *(undefined4 *)((longlong)puVar25 + lVar27) = 0;
        puVar14 = puVar25;
        uVar4 = FUN_1400d1d60((longlong)puVar25);
        if (*(char *)((longlong)puVar8 + (ulonglong)(uVar4 & 0x3fffffff) + 5) == '\0')
        goto LAB_1400c1b69;
        lVar27 = (longlong)puVar25 + (ulonglong)(uVar4 & 0x3fffffff);
        local_48 = param_1;
        goto LAB_1400c1eea;
      }
      uVar12 = uVar4 + 1;
      plVar22 = (longlong *)(ulonglong)uVar12;
      if (((bVar10 == 0x25) &&
          (bVar1 = *(byte *)((longlong)param_2 + (longlong)(int)uVar12),
          ((&DAT_1400fd560)[bVar1] & 8) != 0)) &&
         (bVar2 = *(byte *)((longlong)param_2 + (longlong)(int)uVar4 + 2),
         ((&DAT_1400fd560)[bVar2] & 8) != 0)) {
        plVar22 = (longlong *)(ulonglong)(uVar4 + 3);
        bVar10 = ((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf |
                 (((char)(bVar1 * '\x02') >> 7 & 9U) + bVar1) * '\x10';
        if (bVar10 != 0) goto LAB_1400c1e24;
        for (pcVar23 = (char *)((longlong)(int)(uVar4 + 3) + (longlong)param_2);
            ((cVar48 = *pcVar23, cVar48 != '\0' && (cVar48 != '#')) &&
            ((iVar20 != 0 || (cVar48 != '?')))); pcVar23 = pcVar23 + 1) {
          if (iVar20 == 1) {
            if ((cVar48 == '&') || (cVar48 == '=')) break;
          }
          else if ((iVar20 == 2) && (cVar48 == '&')) break;
          plVar22 = (longlong *)(ulonglong)((int)plVar22 + 1);
        }
        goto LAB_1400c1cd0;
      }
      if (iVar20 != 1) {
        if (((iVar20 != 0) || (bVar10 != 0x3f)) && ((iVar20 != 2 || (bVar10 != 0x26))))
        goto LAB_1400c1e24;
        goto LAB_1400c1e5a;
      }
      if ((bVar10 != 0x3d) && (bVar10 != 0x26)) {
        puVar21 = (uint *)0x1;
        goto LAB_1400c1e24;
      }
      if (*(char *)((longlong)puVar8 + lVar27 + 3) == '\0') {
        pcVar23 = (char *)((longlong)(int)uVar12 + (longlong)param_2);
        while( true ) {
          uVar4 = uVar4 + 1;
          plVar22 = (longlong *)(ulonglong)uVar4;
          puVar21 = (uint *)0x1;
          if (((*pcVar23 == '\0') || (*pcVar23 == '#')) || (pcVar23[-1] == '&')) break;
          pcVar23 = pcVar23 + 1;
        }
        goto LAB_1400c1cd0;
      }
      if (bVar10 != 0x26) {
        puVar21 = (uint *)0x2;
        bVar10 = 0;
        goto LAB_1400c1e24;
      }
      puVar17 = (uint *)(ulonglong)(iVar5 + 1U);
      *(undefined1 *)((longlong)puVar25 + lVar27) = 0;
      lVar27 = (longlong)(int)(iVar5 + 1U);
LAB_1400c1e5a:
      puVar21 = (uint *)0x1;
      bVar10 = 0;
LAB_1400c1e24:
      puVar17 = (uint *)(ulonglong)((int)puVar17 + 1);
      *(byte *)((longlong)puVar25 + lVar27) = bVar10;
    } while( true );
  }
  for (dVar16 = 0.0;
      (cVar48 = *(char *)((longlong)param_2 + (longlong)dVar16 + 7), cVar48 != '\0' &&
      (cVar48 != '/')); dVar16 = (double)((longlong)dVar16 + 1)) {
  }
  iVar5 = (int)(longlong *)((longlong)dVar16 + 7);
  if (iVar5 == 0x10) {
    if (*(char *)((longlong)param_2 + 0xf) == 't' &&
        *(longlong *)((longlong)param_2 + 7) == 0x736f686c61636f6c) {
      plVar3 = (longlong *)0x10;
      goto LAB_1400c1cba;
    }
  }
  else {
    plVar3 = (longlong *)((longlong)dVar16 + 7);
    if (iVar5 == 7) goto LAB_1400c1cba;
  }
  puVar9 = FUN_140005e30((undefined1 (*) [16])"invalid uri authority: %.*s",dVar16,
                         (longlong *)((longlong)param_2 + 7),(longlong)plVar22);
LAB_1400c1b90:
  uVar7 = 1;
LAB_1400c1b96:
  *param_6 = puVar9;
  for (puVar25 = puVar25 + -1;
      ((*(char *)((longlong)puVar25 + 3) != '\0' || (*(char *)((longlong)puVar25 + 2) != '\0')) ||
      ((*(char *)((longlong)puVar25 + 1) != '\0' || ((char)*puVar25 != '\0'))));
      puVar25 = (uint *)((longlong)puVar25 + -1)) {
  }
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(puVar25);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar25);
  puVar25 = (uint *)0x0;
LAB_1400c1bfe:
  *param_3 = uVar19;
  *param_5 = puVar25;
                    /* WARNING: Read-only address (ram,0x0001400fcca0) is written */
  return uVar7;
LAB_1400c1eea:
  puVar24 = (uint *)(lVar27 + 1);
  uVar4 = FUN_1400d1d60((longlong)puVar24);
  uVar4 = uVar4 & 0x3fffffff;
  puVar26 = (uint *)((longlong)puVar24 + (ulonglong)uVar4 + 1);
  puVar14 = puVar26;
  uVar12 = FUN_1400d1d60((longlong)puVar26);
  if (uVar4 == 5) {
    uVar6 = *(byte *)(lVar27 + 5) ^ 0x65 | *puVar24 ^ 0x68636163;
    puVar14 = (uint *)(ulonglong)uVar6;
    if (uVar6 != 0) goto LAB_1400c1ecf;
    local_58 = 0x60000;
    local_54 = 0xfff9ffff;
    ppuVar18 = &PTR_s_shared_140106b80;
    pcVar23 = "cache";
LAB_1400c1f89:
    puVar17 = (uint *)*ppuVar18;
    if (puVar17 != (uint *)0x0) {
      do {
        uVar6 = FUN_1400d1d60((longlong)puVar17);
        if (((uVar6 ^ uVar12) & 0x3fffffff) == 0) {
          puVar21 = (uint *)(ulonglong)(uVar12 & 0x3fffffff);
          iVar5 = FUN_1400d1db0((longlong)puVar26,(longlong)puVar17,
                                (longlong)(ulonglong)(uVar12 & 0x3fffffff));
          if (iVar5 == 0) goto code_r0x0001400c1fe0;
        }
        puVar17 = (uint *)ppuVar18[2];
        ppuVar18 = ppuVar18 + 2;
        if (puVar17 == (uint *)0x0) break;
      } while( true );
    }
    goto LAB_1400c2007;
  }
  if (uVar4 == 4) {
    if (*puVar24 == 0x65646f6d) {
      local_58 = uVar19 & 0x87;
      local_54 = 0xffffff78;
      ppuVar18 = &PTR_DAT_140106bd0;
      pcVar23 = "access";
      goto LAB_1400c1f89;
    }
  }
  else if (uVar4 == 3) {
    uVar11 = *(byte *)(lVar27 + 3) ^ 0x73 | *(ushort *)puVar24 ^ 0x6676;
    puVar14 = (uint *)(ulonglong)uVar11;
    if (uVar11 == 0) {
      local_48 = puVar26;
    }
  }
  goto LAB_1400c1ecf;
code_r0x0001400c1fe0:
  uVar6 = *(uint *)(ppuVar18 + 1);
  if (uVar6 == 0) {
LAB_1400c2007:
    puVar9 = FUN_140005e30((undefined1 (*) [16])"no such %s mode: %s",(double)pcVar23,
                           (longlong *)puVar26,(longlong)plVar22);
    uVar7 = 1;
    goto LAB_1400c1b96;
  }
  if ((int)local_58 < (int)(uVar6 & 0xffffff7f)) {
    puVar9 = FUN_140005e30((undefined1 (*) [16])"%s mode not allowed: %s",(double)pcVar23,
                           (longlong *)puVar26,(longlong)plVar22);
    uVar7 = 3;
    goto LAB_1400c1b96;
  }
  puVar14 = (uint *)(ulonglong)(local_54 & uVar19);
  uVar19 = uVar6 | local_54 & uVar19;
LAB_1400c1ecf:
  lVar27 = (longlong)puVar26 + (ulonglong)(uVar12 & 0x3fffffff);
  if (*(char *)((longlong)puVar24 + (ulonglong)(uVar12 & 0x3fffffff) + (ulonglong)uVar4 + 2) == '\0'
     ) goto LAB_1400c2029;
  goto LAB_1400c1eea;
LAB_1400c2029:
  param_1 = local_48;
LAB_1400c1b69:
  uVar7 = FUN_1400020d0(puVar14,puVar17,(longlong *)puVar21,(longlong)plVar22);
  lVar27 = DAT_14011e840;
  if ((int)uVar7 == 0) {
    if ((param_1 != (uint *)0x0) && (DAT_14011e840 != 0)) {
      do {
        iVar5 = strcmp((char *)param_1,*(char **)(lVar27 + 0x18));
        if (iVar5 == 0) {
          *param_4 = lVar27;
          uVar7 = 0;
          goto LAB_1400c1bfe;
        }
        lVar27 = *(longlong *)(lVar27 + 0x10);
      } while (lVar27 != 0);
      goto LAB_1400c1b76;
    }
    uVar7 = 0;
    *param_4 = DAT_14011e840;
    if (lVar27 != 0) goto LAB_1400c1bfe;
  }
  else {
LAB_1400c1b76:
    *param_4 = 0;
  }
  puVar9 = FUN_140005e30((undefined1 (*) [16])"no such vfs: %s",(double)param_1,(longlong *)puVar21,
                         (longlong)plVar22);
  goto LAB_1400c1b90;
}

