
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3_randomness_part_0(int param_1,undefined1 *param_2)

{
  char cVar1;
  undefined1 uVar2;
  ushort uVar3;
  ushort uVar4;
  ushort uVar5;
  ushort uVar6;
  short sVar7;
  short sVar8;
  short sVar9;
  short sVar10;
  ushort uVar11;
  ushort uVar12;
  ushort uVar13;
  ushort uVar14;
  short sVar15;
  short sVar16;
  short sVar17;
  short sVar18;
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  uint uVar25;
  int iVar26;
  char *pcVar27;
  char *pcVar28;
  long lVar29;
  uint uVar30;
  int *piVar31;
  undefined1 *puVar32;
  undefined1 *puVar33;
  long in_FS_OFFSET;
  byte bVar34;
  int iVar48;
  undefined2 uVar49;
  undefined1 auVar35 [12];
  undefined2 uVar50;
  undefined1 auVar39 [16];
  undefined1 auVar38 [16];
  undefined1 auVar37 [16];
  undefined1 auVar36 [16];
  undefined1 auVar43 [16];
  undefined1 auVar42 [16];
  undefined1 auVar41 [16];
  undefined1 auVar40 [16];
  undefined1 auVar46 [16];
  undefined1 auVar45 [16];
  undefined1 auVar44 [16];
  undefined1 auVar47 [16];
  undefined2 uVar63;
  undefined1 auVar54 [16];
  undefined1 auVar53 [16];
  undefined1 auVar52 [16];
  undefined1 auVar51 [16];
  undefined1 auVar58 [16];
  undefined1 auVar57 [16];
  undefined1 auVar56 [16];
  undefined1 auVar55 [16];
  undefined1 auVar61 [16];
  undefined1 auVar60 [16];
  undefined1 auVar59 [16];
  undefined1 auVar62 [16];
  undefined1 auVar64 [16];
  int iVar65;
  undefined2 uVar66;
  undefined2 uVar67;
  int iVar68;
  undefined2 uVar69;
  int iVar70;
  int iVar71;
  int local_128 [64];
  int local_28 [2];
  long local_20;
  
  bVar34 = 0;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (sqlite3Prng == '\0') {
    iVar26 = sqlite3_initialize();
    DAT_004db742 = 0;
    if ((iVar26 == 0) && (vfsList != 0)) {
      _DAT_004db741 = 0;
      if (DAT_004d9304 == 0) {
        (**(code **)(vfsList + 0x68))(vfsList,0x100,local_128);
        uVar30 = (uint)DAT_004db741;
      }
      else {
        uVar30 = 0;
        piVar31 = local_128;
        for (lVar29 = 0x20; lVar29 != 0; lVar29 = lVar29 + -1) {
          piVar31[0] = 0;
          piVar31[1] = 0;
          piVar31 = piVar31 + ((ulong)bVar34 * -2 + 1) * 2;
        }
        local_128[0] = DAT_004d9304;
      }
    }
    else {
      uVar30 = 0;
      piVar31 = local_128;
      for (lVar29 = 0x20; lVar29 != 0; lVar29 = lVar29 + -1) {
        piVar31[0] = 0;
        piVar31[1] = 0;
        piVar31 = piVar31 + ((ulong)bVar34 * -2 + 1) * 2;
      }
    }
    piVar31 = local_128;
    pcVar27 = &DAT_004db743;
    auVar64 = _DAT_004c2e70;
    do {
      pcVar28 = pcVar27 + 0x10;
      iVar65 = auVar64._0_4_;
      iVar68 = auVar64._4_4_;
      iVar70 = auVar64._8_4_;
      iVar71 = auVar64._12_4_;
      auVar54._0_12_ = auVar64._0_12_;
      auVar54._12_2_ = auVar64._6_2_;
      auVar54._14_2_ = (short)((uint)(iVar68 + 4) >> 0x10);
      auVar53._12_4_ = auVar54._12_4_;
      auVar53._0_10_ = auVar64._0_10_;
      uVar67 = (undefined2)(iVar68 + 4);
      auVar53._10_2_ = uVar67;
      uVar63 = auVar64._4_2_;
      auVar52._10_6_ = auVar53._10_6_;
      auVar52._0_8_ = auVar64._0_8_;
      auVar52._8_2_ = uVar63;
      uVar66 = (undefined2)((uint)(iVar65 + 4) >> 0x10);
      auVar21._2_8_ = auVar52._8_8_;
      auVar21._0_2_ = uVar66;
      auVar21._10_6_ = 0;
      auVar62._0_2_ = auVar64._0_2_;
      auVar51._12_4_ = 0;
      auVar51._0_12_ = SUB1612(auVar21 << 0x30,4);
      auVar51 = auVar51 << 0x20;
      uVar49 = auVar64._8_2_;
      uVar69 = (undefined2)(iVar70 + 4);
      uVar50 = auVar64._12_2_;
      auVar58._0_12_ = auVar51._0_12_;
      auVar58._12_2_ = uVar66;
      auVar58._14_2_ = (short)((uint)(iVar70 + 4) >> 0x10);
      auVar57._12_4_ = auVar58._12_4_;
      auVar57._0_10_ = auVar51._0_10_;
      auVar57._10_2_ = auVar64._10_2_;
      auVar56._10_6_ = auVar57._10_6_;
      auVar56._0_8_ = auVar51._0_8_;
      auVar56._8_2_ = auVar64._2_2_;
      auVar22._2_8_ = auVar56._8_8_;
      auVar22._0_2_ = uVar69;
      auVar22._10_6_ = 0;
      auVar55._12_4_ = 0;
      auVar55._0_12_ = SUB1612(auVar22 << 0x30,4);
      auVar55 = auVar55 << 0x20;
      auVar64._0_4_ = iVar65 + 0x10;
      auVar64._4_4_ = iVar68 + 0x10;
      auVar64._8_4_ = iVar70 + 0x10;
      auVar64._12_4_ = iVar71 + 0x10;
      iVar26 = iVar65 + 8;
      iVar48 = iVar68 + 8;
      auVar35._0_8_ = CONCAT44(iVar48,iVar26);
      auVar35._8_4_ = iVar70 + 8;
      auVar61._0_12_ = auVar55._0_12_;
      auVar61._12_2_ = uVar69;
      auVar61._14_2_ = (short)(iVar71 + 4);
      auVar60._12_4_ = auVar61._12_4_;
      auVar60._0_10_ = auVar55._0_10_;
      auVar60._10_2_ = uVar67;
      auVar59._10_6_ = auVar60._10_6_;
      auVar59._0_8_ = auVar55._0_8_;
      auVar59._8_2_ = (short)(iVar65 + 4);
      auVar62._8_8_ = auVar59._8_8_;
      auVar62._6_2_ = uVar50;
      auVar62._4_2_ = uVar49;
      auVar62._2_2_ = uVar63;
      auVar39._12_2_ = (short)((uint)iVar48 >> 0x10);
      auVar39._0_12_ = auVar35;
      auVar39._14_2_ = (short)((uint)(iVar68 + 0xc) >> 0x10);
      auVar38._12_4_ = auVar39._12_4_;
      auVar38._0_10_ = auVar35._0_10_;
      uVar50 = (undefined2)(iVar68 + 0xc);
      auVar38._10_2_ = uVar50;
      auVar37._10_6_ = auVar38._10_6_;
      auVar37._8_2_ = (short)iVar48;
      auVar37._0_8_ = auVar35._0_8_;
      uVar49 = (undefined2)((uint)(iVar65 + 0xc) >> 0x10);
      auVar23._2_8_ = auVar37._8_8_;
      auVar23._0_2_ = uVar49;
      auVar23._10_6_ = 0;
      auVar47._0_2_ = (undefined2)iVar26;
      auVar36._12_4_ = 0;
      auVar36._0_12_ = SUB1612(auVar23 << 0x30,4);
      auVar36 = auVar36 << 0x20;
      auVar19._8_2_ = 0xff;
      auVar19._0_8_ = 0xff00ff00ff00ff;
      auVar19._10_2_ = 0xff;
      auVar19._12_2_ = 0xff;
      auVar19._14_2_ = 0xff;
      auVar62 = auVar62 & auVar19;
      uVar63 = (undefined2)(iVar70 + 0xc);
      auVar43._0_12_ = auVar36._0_12_;
      auVar43._12_2_ = uVar49;
      auVar43._14_2_ = (short)((uint)(iVar70 + 0xc) >> 0x10);
      auVar42._12_4_ = auVar43._12_4_;
      auVar42._0_10_ = auVar36._0_10_;
      auVar42._10_2_ = (short)((uint)auVar35._8_4_ >> 0x10);
      auVar41._10_6_ = auVar42._10_6_;
      auVar41._0_8_ = auVar36._0_8_;
      auVar41._8_2_ = (short)((uint)iVar26 >> 0x10);
      auVar24._2_8_ = auVar41._8_8_;
      auVar24._0_2_ = uVar63;
      auVar24._10_6_ = 0;
      auVar40._12_4_ = 0;
      auVar40._0_12_ = SUB1612(auVar24 << 0x30,4);
      auVar40 = auVar40 << 0x20;
      auVar46._0_12_ = auVar40._0_12_;
      auVar46._12_2_ = uVar63;
      auVar46._14_2_ = (short)(iVar71 + 0xc);
      auVar45._12_4_ = auVar46._12_4_;
      auVar45._0_10_ = auVar40._0_10_;
      auVar45._10_2_ = uVar50;
      auVar44._10_6_ = auVar45._10_6_;
      auVar44._0_8_ = auVar40._0_8_;
      auVar44._8_2_ = (short)(iVar65 + 0xc);
      auVar47._8_8_ = auVar44._8_8_;
      auVar47._6_2_ = (short)(iVar71 + 8);
      auVar47._4_2_ = (short)auVar35._8_4_;
      auVar47._2_2_ = (short)iVar48;
      auVar20._8_2_ = 0xff;
      auVar20._0_8_ = 0xff00ff00ff00ff;
      auVar20._10_2_ = 0xff;
      auVar20._12_2_ = 0xff;
      auVar20._14_2_ = 0xff;
      auVar47 = auVar47 & auVar20;
      uVar3 = auVar62._0_2_;
      uVar4 = auVar62._2_2_;
      uVar5 = auVar62._4_2_;
      uVar6 = auVar62._6_2_;
      sVar7 = auVar62._8_2_;
      sVar8 = auVar62._10_2_;
      sVar9 = auVar62._12_2_;
      sVar10 = auVar62._14_2_;
      uVar11 = auVar47._0_2_;
      uVar12 = auVar47._2_2_;
      uVar13 = auVar47._4_2_;
      uVar14 = auVar47._6_2_;
      sVar15 = auVar47._8_2_;
      sVar16 = auVar47._10_2_;
      sVar17 = auVar47._12_2_;
      sVar18 = auVar47._14_2_;
      *pcVar27 = (uVar3 != 0) * (uVar3 < 0x100) * auVar62[0] - (0xff < uVar3);
      pcVar27[1] = (uVar4 != 0) * (uVar4 < 0x100) * auVar62[2] - (0xff < uVar4);
      pcVar27[2] = (uVar5 != 0) * (uVar5 < 0x100) * auVar62[4] - (0xff < uVar5);
      pcVar27[3] = (uVar6 != 0) * (uVar6 < 0x100) * auVar62[6] - (0xff < uVar6);
      pcVar27[4] = (0 < sVar7) * (sVar7 < 0x100) * auVar62[8] - (0xff < sVar7);
      pcVar27[5] = (0 < sVar8) * (sVar8 < 0x100) * auVar62[10] - (0xff < sVar8);
      pcVar27[6] = (0 < sVar9) * (sVar9 < 0x100) * auVar62[0xc] - (0xff < sVar9);
      pcVar27[7] = (0 < sVar10) * (sVar10 < 0x100) * auVar62[0xe] - (0xff < sVar10);
      pcVar27[8] = (uVar11 != 0) * (uVar11 < 0x100) * auVar47[0] - (0xff < uVar11);
      pcVar27[9] = (uVar12 != 0) * (uVar12 < 0x100) * auVar47[2] - (0xff < uVar12);
      pcVar27[10] = (uVar13 != 0) * (uVar13 < 0x100) * auVar47[4] - (0xff < uVar13);
      pcVar27[0xb] = (uVar14 != 0) * (uVar14 < 0x100) * auVar47[6] - (0xff < uVar14);
      pcVar27[0xc] = (0 < sVar15) * (sVar15 < 0x100) * auVar47[8] - (0xff < sVar15);
      pcVar27[0xd] = (0 < sVar16) * (sVar16 < 0x100) * auVar47[10] - (0xff < sVar16);
      pcVar27[0xe] = (0 < sVar17) * (sVar17 < 0x100) * auVar47[0xc] - (0xff < sVar17);
      pcVar27[0xf] = (0 < sVar18) * (sVar18 < 0x100) * auVar47[0xe] - (0xff < sVar18);
      pcVar27 = pcVar28;
    } while (pcVar28 != &DAT_004db843);
    pcVar27 = &DAT_004db743;
    do {
      cVar1 = *pcVar27;
      iVar26 = *piVar31;
      piVar31 = (int *)((long)piVar31 + 1);
      DAT_004db742 = DAT_004db742 + (char)iVar26 + cVar1;
      DAT_004db842 = (&DAT_004db743)[DAT_004db742];
      (&DAT_004db743)[DAT_004db742] = cVar1;
      *pcVar27 = DAT_004db842;
      pcVar27 = pcVar27 + 1;
    } while (local_28 != piVar31);
    (&DAT_004db743)[DAT_004db742] = cVar1;
    sqlite3Prng = '\x01';
  }
  else {
    uVar30 = (uint)DAT_004db741;
  }
  puVar32 = param_2;
  do {
    puVar33 = puVar32 + 1;
    uVar25 = (uVar30 - (int)param_2) + 1 + (int)puVar32 & 0xff;
    cVar1 = (&DAT_004db743)[uVar25];
    DAT_004db742 = DAT_004db742 + cVar1;
    uVar2 = (&DAT_004db743)[DAT_004db742];
    (&DAT_004db743)[uVar25] = uVar2;
    (&DAT_004db743)[DAT_004db742] = cVar1;
    *puVar32 = (&DAT_004db743)[(byte)((&DAT_004db743)[uVar25] + cVar1)];
    puVar32 = puVar33;
  } while (puVar33 != param_2 + (ulong)(param_1 - 1) + 1);
  (&DAT_004db743)[uVar25] = uVar2;
  _DAT_004db741 = CONCAT11(DAT_004db742,(char)uVar30 + (char)param_1);
  (&DAT_004db743)[DAT_004db742] = cVar1;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

