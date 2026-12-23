
ulong pagerAddPageToRollbackJournal(long param_1)

{
  byte *pbVar1;
  byte *pbVar2;
  ulong uVar3;
  byte *pbVar4;
  byte *pbVar5;
  byte *pbVar6;
  byte *pbVar7;
  byte *pbVar8;
  byte *pbVar9;
  byte *pbVar10;
  byte *pbVar11;
  byte *pbVar12;
  byte *pbVar13;
  byte *pbVar14;
  byte *pbVar15;
  byte *pbVar16;
  byte *pbVar17;
  uint uVar18;
  undefined4 uVar19;
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  uint3 uVar22;
  uint3 uVar23;
  uint3 uVar24;
  uint3 uVar25;
  bool bVar26;
  uint uVar27;
  long *plVar28;
  ulong uVar29;
  ulong uVar30;
  long lVar31;
  ulong uVar32;
  long lVar33;
  byte *pbVar34;
  byte *pbVar35;
  byte *pbVar36;
  byte *pbVar37;
  byte *pbVar38;
  byte *pbVar39;
  byte *pbVar40;
  byte *pbVar41;
  byte *pbVar42;
  byte *pbVar43;
  byte *pbVar44;
  byte *pbVar45;
  byte *pbVar46;
  byte *pbVar47;
  byte *pbVar48;
  byte *pbVar49;
  long lVar50;
  long lVar51;
  long lVar52;
  uint uVar53;
  int iVar54;
  int iVar58;
  int iVar59;
  int iVar60;
  undefined1 auVar55 [16];
  undefined1 auVar56 [16];
  undefined1 auVar57 [16];
  int iVar61;
  int iVar62;
  int iVar63;
  int iVar64;
  int iVar65;
  int iVar66;
  int iVar67;
  int iVar68;
  int iVar69;
  int iVar70;
  int iVar71;
  int iVar72;
  int iVar73;
  byte bVar75;
  int iVar74;
  int iVar76;
  int iVar77;
  int iVar78;
  int iVar79;
  int iVar80;
  int iVar81;
  int iVar82;
  int iVar83;
  int iVar84;
  int iVar85;
  int iVar86;
  int iVar87;
  int iVar88;
  int iVar89;
  undefined4 local_48;
  undefined4 local_44;
  
  lVar52 = *(long *)(param_1 + 0x28);
  lVar50 = *(long *)(param_1 + 8);
  lVar51 = *(long *)(lVar52 + 0x60);
  iVar54 = *(int *)(lVar52 + 0x38);
  uVar18 = *(int *)(lVar52 + 0xc0) - 200;
  uVar29 = (ulong)uVar18;
  if ((int)uVar18 < 1) goto LAB_0105aff8;
  uVar32 = 0;
  if (199 < uVar29) {
    uVar32 = uVar29 - 200;
  }
  if (0xaf0 < uVar32) {
    auVar56._8_8_ = 0;
    auVar56._0_8_ = uVar32 + 199;
    uVar3 = SUB168(auVar56 * ZEXT816(0x147ae147ae147af),8) + 1;
    if (uVar32 < 0x1771) {
      uVar30 = 0;
    }
    else {
      iVar61 = 0;
      iVar62 = 0;
      iVar63 = 0;
      iVar64 = 0;
      iVar65 = 0;
      iVar66 = 0;
      iVar67 = 0;
      iVar68 = 0;
      iVar69 = 0;
      iVar70 = 0;
      iVar71 = 0;
      iVar72 = 0;
      uVar30 = uVar3 & 0x3ffffe0;
      iVar73 = 0;
      iVar74 = 0;
      iVar76 = 0;
      iVar77 = 0;
      iVar82 = 0;
      iVar83 = 0;
      iVar84 = 0;
      iVar85 = 0;
      pbVar34 = (byte *)(uVar29 + lVar50 + -3000);
      iVar78 = 0;
      iVar79 = 0;
      iVar80 = 0;
      iVar81 = 0;
      iVar86 = 0;
      iVar87 = 0;
      iVar88 = 0;
      iVar89 = 0;
      iVar58 = 0;
      iVar59 = 0;
      iVar60 = 0;
      uVar32 = uVar3 & 0x3ffffe0;
      do {
        pbVar1 = pbVar34 + 3000;
        pbVar49 = pbVar34 + -0x708;
        pbVar5 = pbVar34 + 0xaf0;
        pbVar2 = pbVar34 + 0x578;
        pbVar4 = pbVar34 + -200;
        pbVar6 = pbVar34 + 0x4b0;
        pbVar48 = pbVar34 + -400;
        pbVar35 = pbVar34 + -2000;
        pbVar7 = pbVar34 + 0xa28;
        pbVar8 = pbVar34 + 1000;
        pbVar36 = pbVar34 + -600;
        pbVar42 = pbVar34 + -0x898;
        pbVar9 = pbVar34 + 0x960;
        pbVar10 = pbVar34 + 800;
        pbVar43 = pbVar34 + -800;
        pbVar37 = pbVar34 + -0x960;
        uVar32 = uVar32 - 0x20;
        pbVar11 = pbVar34 + 0x898;
        pbVar12 = pbVar34 + 600;
        pbVar38 = pbVar34 + -1000;
        pbVar44 = pbVar34 + -0xa28;
        pbVar13 = pbVar34 + 2000;
        pbVar14 = pbVar34 + 400;
        pbVar45 = pbVar34 + -0x4b0;
        pbVar39 = pbVar34 + -0xaf0;
        pbVar15 = pbVar34 + 0x708;
        pbVar16 = pbVar34 + 200;
        pbVar40 = pbVar34 + -0x578;
        pbVar46 = pbVar34 + -3000;
        pbVar17 = pbVar34 + 0x640;
        pbVar47 = pbVar34 + -0x640;
        pbVar41 = pbVar34 + -0xc80;
        bVar75 = *pbVar34;
        pbVar34 = pbVar34 + -0x1900;
        uVar22 = CONCAT12(*pbVar7,CONCAT11(*pbVar5,*pbVar1));
        uVar23 = CONCAT12(*pbVar8,CONCAT11(*pbVar6,*pbVar2));
        uVar24 = CONCAT12(*pbVar36,CONCAT11(*pbVar48,*pbVar4));
        uVar25 = CONCAT12(*pbVar42,CONCAT11(*pbVar35,*pbVar49));
        iVar65 = iVar65 + (CONCAT12(*pbVar13,(ushort)*pbVar11) & 0xffff);
        iVar66 = iVar66 + (uint)*pbVar13;
        iVar67 = iVar67 + (uint)*pbVar15;
        iVar68 = iVar68 + (uint)*pbVar17;
        iVar54 = iVar54 + (uVar22 & 0xff);
        iVar58 = iVar58 + ((uVar22 & 0xff00) >> 8);
        iVar59 = iVar59 + (uint)*pbVar7;
        iVar60 = iVar60 + (uint)*pbVar9;
        iVar69 = iVar69 + (CONCAT12(*pbVar14,(ushort)*pbVar12) & 0xffff);
        iVar70 = iVar70 + (uint)*pbVar14;
        iVar71 = iVar71 + (uint)*pbVar16;
        iVar72 = iVar72 + (uint)bVar75;
        iVar61 = iVar61 + (uVar23 & 0xff);
        iVar62 = iVar62 + ((uVar23 & 0xff00) >> 8);
        iVar63 = iVar63 + (uint)*pbVar8;
        iVar64 = iVar64 + (uint)*pbVar10;
        iVar82 = iVar82 + (CONCAT12(*pbVar45,(ushort)*pbVar38) & 0xffff);
        iVar83 = iVar83 + (uint)*pbVar45;
        iVar84 = iVar84 + (uint)*pbVar40;
        iVar85 = iVar85 + (uint)*pbVar47;
        iVar86 = iVar86 + (CONCAT12(*pbVar39,(ushort)*pbVar44) & 0xffff);
        iVar87 = iVar87 + (uint)*pbVar39;
        iVar88 = iVar88 + (uint)*pbVar46;
        iVar89 = iVar89 + (uint)*pbVar41;
        iVar73 = iVar73 + (uVar24 & 0xff);
        iVar74 = iVar74 + ((uVar24 & 0xff00) >> 8);
        iVar76 = iVar76 + (uint)*pbVar36;
        iVar77 = iVar77 + (uint)*pbVar43;
        iVar78 = iVar78 + (uVar25 & 0xff);
        iVar79 = iVar79 + ((uVar25 & 0xff00) >> 8);
        iVar80 = iVar80 + (uint)*pbVar42;
        iVar81 = iVar81 + (uint)*pbVar37;
      } while (uVar32 != 0);
      iVar54 = iVar73 + iVar54 + iVar78 + iVar61 + iVar82 + iVar65 + iVar86 + iVar69 +
               iVar74 + iVar58 + iVar79 + iVar62 + iVar83 + iVar66 + iVar87 + iVar70 +
               iVar76 + iVar59 + iVar80 + iVar63 + iVar84 + iVar67 + iVar88 + iVar71 +
               iVar77 + iVar60 + iVar81 + iVar64 + iVar85 + iVar68 + iVar89 + iVar72;
      if (uVar3 == uVar30) goto LAB_0105aff8;
      if (((uint)uVar3 >> 4 & 1) == 0) {
        uVar29 = uVar29 + (long)(int)uVar30 * -200;
        goto LAB_0105afe8;
      }
    }
    uVar32 = uVar3 & 0x3fffff0;
    lVar33 = uVar29 + uVar30 * -200;
    iVar61 = 0;
    iVar62 = 0;
    iVar63 = 0;
    iVar64 = 0;
    iVar65 = 0;
    iVar66 = 0;
    iVar67 = 0;
    iVar68 = 0;
    iVar69 = 0;
    iVar70 = 0;
    iVar71 = 0;
    iVar72 = 0;
    uVar29 = uVar29 + (long)(int)uVar32 * -200;
    lVar31 = uVar30 - uVar32;
    iVar58 = 0;
    iVar59 = 0;
    iVar60 = 0;
    pbVar34 = (byte *)(lVar33 + lVar50 + -3000);
    do {
      pbVar1 = pbVar34 + 0x578;
      pbVar2 = pbVar34 + 3000;
      pbVar4 = pbVar34 + 0x4b0;
      pbVar5 = pbVar34 + 0xaf0;
      lVar31 = lVar31 + 0x10;
      pbVar6 = pbVar34 + 1000;
      pbVar7 = pbVar34 + 0xa28;
      pbVar8 = pbVar34 + 800;
      pbVar9 = pbVar34 + 0x960;
      pbVar10 = pbVar34 + 600;
      pbVar11 = pbVar34 + 0x898;
      pbVar12 = pbVar34 + 400;
      pbVar13 = pbVar34 + 2000;
      pbVar14 = pbVar34 + 200;
      pbVar15 = pbVar34 + 0x708;
      pbVar16 = pbVar34 + 0x640;
      bVar75 = *pbVar34;
      pbVar34 = pbVar34 + -0xc80;
      iVar69 = iVar69 + (CONCAT12(*pbVar12,(ushort)*pbVar10) & 0xffff);
      iVar70 = iVar70 + (uint)*pbVar12;
      iVar71 = iVar71 + (uint)*pbVar14;
      iVar72 = iVar72 + (uint)bVar75;
      iVar65 = iVar65 + (CONCAT12(*pbVar13,(ushort)*pbVar11) & 0xffff);
      iVar66 = iVar66 + (uint)*pbVar13;
      iVar67 = iVar67 + (uint)*pbVar15;
      iVar68 = iVar68 + (uint)*pbVar16;
      iVar61 = iVar61 + (CONCAT12(*pbVar4,(ushort)*pbVar1) & 0xffff);
      iVar62 = iVar62 + (uint)*pbVar4;
      iVar63 = iVar63 + (uint)*pbVar6;
      iVar64 = iVar64 + (uint)*pbVar8;
      iVar54 = iVar54 + (CONCAT12(*pbVar5,(ushort)*pbVar2) & 0xffff);
      iVar58 = iVar58 + (uint)*pbVar5;
      iVar59 = iVar59 + (uint)*pbVar7;
      iVar60 = iVar60 + (uint)*pbVar9;
    } while (lVar31 != 0);
    iVar54 = iVar54 + iVar61 + iVar65 + iVar69 + iVar58 + iVar62 + iVar66 + iVar70 +
             iVar59 + iVar63 + iVar67 + iVar71 + iVar60 + iVar64 + iVar68 + iVar72;
    if (uVar3 == uVar32) goto LAB_0105aff8;
  }
LAB_0105afe8:
  do {
    pbVar34 = (byte *)(lVar50 + uVar29);
    bVar26 = 199 < uVar29;
    uVar29 = uVar29 - 200;
    iVar54 = iVar54 + (uint)*pbVar34;
  } while (bVar26 && uVar29 != 0);
LAB_0105aff8:
  plVar28 = *(long **)(lVar52 + 0x50);
  uVar19 = *(undefined4 *)(param_1 + 0x30);
  auVar55._4_4_ = uVar19;
  auVar55._0_4_ = uVar19;
  auVar55._8_4_ = uVar19;
  auVar55._12_4_ = uVar19;
  lVar31 = *plVar28;
  auVar20._8_4_ = 0xfffffff8;
  auVar20._0_8_ = 0xfffffff0ffffffe8;
  auVar20._12_4_ = 0;
  auVar56 = NEON_ushl(auVar55,auVar20,4);
  *(ushort *)(param_1 + 0x34) = *(ushort *)(param_1 + 0x34) | 8;
  local_48 = CONCAT13(auVar56[0xc],CONCAT12(auVar56[8],CONCAT11(auVar56[4],auVar56[0])));
  uVar29 = (**(code **)(lVar31 + 0x18))(plVar28,&local_48,4,lVar51);
  if ((int)uVar29 == 0) {
    lVar51 = lVar51 + 4;
    uVar29 = (**(code **)(**(long **)(lVar52 + 0x50) + 0x18))
                       (*(long **)(lVar52 + 0x50),lVar50,*(undefined4 *)(lVar52 + 0xc0),lVar51);
    if ((int)uVar29 == 0) {
      auVar57._4_4_ = iVar54;
      auVar57._0_4_ = iVar54;
      auVar57._8_4_ = iVar54;
      auVar57._12_4_ = iVar54;
      auVar21._8_4_ = 0xfffffff8;
      auVar21._0_8_ = 0xfffffff0ffffffe8;
      auVar21._12_4_ = 0;
      auVar56 = NEON_ushl(auVar57,auVar21,4);
      local_44 = CONCAT13(auVar56[0xc],CONCAT12(auVar56[8],CONCAT11(auVar56[4],auVar56[0])));
      uVar29 = (**(code **)(**(long **)(lVar52 + 0x50) + 0x18))
                         (*(long **)(lVar52 + 0x50),&local_44,4,lVar51 + *(long *)(lVar52 + 0xc0));
      if ((int)uVar29 == 0) {
        uVar19 = *(undefined4 *)(param_1 + 0x30);
        *(int *)(lVar52 + 0x34) = *(int *)(lVar52 + 0x34) + 1;
        *(long *)(lVar52 + 0x60) = *(long *)(lVar52 + 0xc0) + *(long *)(lVar52 + 0x60) + 8;
        uVar29 = sqlite3BitvecSet(*(undefined8 *)(lVar52 + 0x40),uVar19);
        iVar54 = *(int *)(lVar52 + 0x80);
        if (0 < iVar54) {
          uVar18 = *(uint *)(param_1 + 0x30);
          lVar50 = 0;
          lVar51 = 0;
          uVar53 = 0;
          do {
            lVar31 = *(long *)(lVar52 + 0x78) + lVar50;
            if (uVar18 <= *(uint *)(lVar31 + 0x18)) {
              uVar29 = uVar29 & 0xffffffff;
              uVar27 = sqlite3BitvecSet(*(undefined8 *)(lVar31 + 0x10),uVar18);
              iVar54 = *(int *)(lVar52 + 0x80);
              uVar53 = uVar27 | uVar53;
            }
            lVar51 = lVar51 + 1;
            lVar50 = lVar50 + 0x38;
          } while (lVar51 < iVar54);
          uVar29 = (ulong)(uVar53 | (uint)uVar29);
        }
      }
    }
  }
  return uVar29;
}

