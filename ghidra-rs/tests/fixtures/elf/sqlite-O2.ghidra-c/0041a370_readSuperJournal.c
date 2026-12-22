
int readSuperJournal(long *param_1,undefined1 (*param_2) [16],uint param_3)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  undefined1 auVar5 [14];
  undefined1 auVar6 [12];
  unkbyte10 Var7;
  undefined1 auVar8 [12];
  uint uVar9;
  int iVar10;
  int iVar11;
  undefined1 (*pauVar12) [16];
  char *pcVar13;
  ulong uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  ulong uVar18;
  long in_FS_OFFSET;
  undefined2 uVar19;
  undefined4 uVar20;
  int iVar21;
  undefined6 uVar22;
  undefined8 uVar23;
  undefined1 auVar24 [12];
  undefined1 auVar25 [12];
  undefined1 auVar26 [14];
  undefined1 auVar27 [16];
  int iVar28;
  undefined1 auVar29 [12];
  undefined1 auVar36 [16];
  undefined1 auVar35 [16];
  undefined1 auVar34 [16];
  undefined1 auVar33 [16];
  undefined1 auVar32 [16];
  undefined1 auVar31 [16];
  undefined1 auVar30 [16];
  undefined1 auVar37 [16];
  int iVar38;
  int iVar39;
  int iVar40;
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar47 [16];
  undefined1 auVar46 [16];
  undefined1 auVar45 [16];
  undefined1 auVar44 [16];
  undefined1 auVar43 [16];
  undefined1 auVar50 [16];
  undefined1 auVar49 [16];
  undefined1 auVar48 [16];
  long local_40;
  uint local_38;
  undefined4 uStack_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  (*param_2)[0] = 0;
  iVar10 = (**(code **)(*param_1 + 0x30))(param_1,&local_40);
  iVar11 = iVar10;
  if ((iVar10 != 0) || (local_40 < 0x10)) goto LAB_0041a3b1;
  iVar11 = (**(code **)(*param_1 + 0x10))(param_1,&local_38,4,local_40 + -0x10);
  uVar9 = local_38;
  if (iVar11 != 0) goto LAB_0041a3b1;
  uVar2 = local_38 >> 0x18;
  uVar3 = (local_38 & 0xff0000) >> 8;
  uVar4 = (local_38 & 0xff00) << 8;
  uVar16 = local_38 << 0x18;
  uVar17 = uVar2 | uVar3 | uVar4 | uVar16;
  iVar11 = iVar10;
  if (param_3 <= uVar17) goto LAB_0041a3b1;
  uVar18 = (ulong)uVar17;
  if ((local_40 + -0xf <= (long)uVar18) || (local_38 == 0)) goto LAB_0041a3b1;
  iVar11 = (**(code **)(*param_1 + 0x10))(param_1,&local_38,4,local_40 + -0xc);
  uVar15 = local_38;
  if ((iVar11 != 0) ||
     (((iVar11 = (**(code **)(*param_1 + 0x10))(param_1,&local_38,8,local_40 + -8), iVar11 != 0 ||
       (iVar11 = iVar10, CONCAT44(uStack_34,local_38) != -0x289c5edf06fa2a27)) ||
      (iVar11 = (**(code **)(*param_1 + 0x10))(param_1,param_2,uVar17,(local_40 + -0x10) - uVar18),
      iVar11 != 0)))) goto LAB_0041a3b1;
  uVar15 = uVar15 >> 0x18 | (uVar15 & 0xff0000) >> 8 | (uVar15 & 0xff00) << 8 | uVar15 << 0x18;
  if (uVar17 - 1 < 0xf) {
    uVar16 = 0;
LAB_0041a5aa:
    pcVar13 = *param_2 + uVar16;
    iVar11 = (int)pcVar13;
    do {
      cVar1 = *pcVar13;
      pcVar13 = pcVar13 + 1;
      uVar15 = uVar15 - (int)cVar1;
    } while ((uVar16 - iVar11) + (int)pcVar13 < uVar17);
  }
  else {
    iVar11 = 0;
    iVar38 = 0;
    iVar39 = 0;
    iVar40 = 0;
    pauVar12 = param_2;
    do {
      auVar27 = *pauVar12;
      pauVar12 = pauVar12 + 1;
      uVar19 = CONCAT11(-(auVar27[8] < '\0'),auVar27[8]);
      uVar20 = CONCAT13(-(auVar27[9] < SUB161((undefined1  [16])0x0,9)),CONCAT12(auVar27[9],uVar19))
      ;
      uVar22 = CONCAT15(-(auVar27[10] < SUB161((undefined1  [16])0x0,10)),
                        CONCAT14(auVar27[10],uVar20));
      uVar23 = CONCAT17(-(auVar27[0xb] < SUB161((undefined1  [16])0x0,0xb)),
                        CONCAT16(auVar27[0xb],uVar22));
      auVar24._0_10_ =
           CONCAT19(-(auVar27[0xc] < SUB161((undefined1  [16])0x0,0xc)),
                    CONCAT18(auVar27[0xc],uVar23));
      auVar24[10] = auVar27[0xd];
      auVar24[0xb] = -(auVar27[0xd] < SUB161((undefined1  [16])0x0,0xd));
      auVar26[0xc] = auVar27[0xe];
      auVar26._0_12_ = auVar24;
      auVar26[0xd] = -(auVar27[0xe] < SUB161((undefined1  [16])0x0,0xe));
      auVar42[0xe] = auVar27[0xf];
      auVar42._0_14_ = auVar26;
      auVar42[0xf] = -(auVar27[0xf] < SUB161((undefined1  [16])0x0,0xf));
      auVar36._0_14_ = auVar27._0_14_;
      auVar36[0xe] = auVar27[7];
      auVar36[0xf] = -(auVar27[7] < '\0');
      auVar35._14_2_ = auVar36._14_2_;
      auVar35._0_13_ = auVar27._0_13_;
      auVar35[0xd] = -(auVar27[6] < '\0');
      auVar34._13_3_ = auVar35._13_3_;
      auVar34._0_12_ = auVar27._0_12_;
      auVar34[0xc] = auVar27[6];
      auVar33._12_4_ = auVar34._12_4_;
      auVar33._0_11_ = auVar27._0_11_;
      auVar33[0xb] = -(auVar27[5] < '\0');
      auVar32._11_5_ = auVar33._11_5_;
      auVar32._0_10_ = auVar27._0_10_;
      auVar32[10] = auVar27[5];
      auVar41._10_6_ = auVar32._10_6_;
      auVar41._0_9_ = auVar27._0_9_;
      auVar41[9] = -(auVar27[4] < '\0');
      auVar31._9_7_ = auVar41._9_7_;
      auVar31._0_8_ = auVar27._0_8_;
      auVar31[8] = auVar27[4];
      Var7 = CONCAT91(CONCAT81(auVar31._8_8_,-(auVar27[3] < '\0')),auVar27[3]);
      auVar6._2_10_ = Var7;
      auVar6[1] = -(auVar27[2] < '\0');
      auVar6[0] = auVar27[2];
      auVar5._2_12_ = auVar6;
      auVar5[1] = -(auVar27[1] < '\0');
      auVar5[0] = auVar27[1];
      auVar30._0_2_ = CONCAT11(-(auVar27[0] < '\0'),auVar27[0]);
      auVar30._2_14_ = auVar5;
      auVar41 = psraw(auVar42,0xf);
      auVar47._12_2_ = (short)((ulong)uVar23 >> 0x30);
      auVar47._0_12_ = auVar24;
      auVar47._14_2_ = auVar41._6_2_;
      auVar46._12_4_ = auVar47._12_4_;
      auVar46._10_2_ = auVar41._4_2_;
      auVar46._0_10_ = auVar24._0_10_;
      auVar45._10_6_ = auVar46._10_6_;
      auVar45._8_2_ = (short)((uint6)uVar22 >> 0x20);
      auVar45._0_8_ = uVar23;
      auVar44._8_8_ = auVar45._8_8_;
      auVar44._6_2_ = auVar41._2_2_;
      auVar44._0_6_ = uVar22;
      auVar43._6_10_ = auVar44._6_10_;
      auVar43._4_2_ = (short)((uint)uVar20 >> 0x10);
      auVar43._0_4_ = uVar20;
      iVar21 = CONCAT22(auVar41._8_2_,(short)((unkuint10)auVar24._0_10_ >> 0x40));
      auVar25._0_8_ = CONCAT26(auVar41._10_2_,CONCAT24(auVar24._10_2_,iVar21));
      auVar25._8_2_ = auVar26._12_2_;
      auVar25._10_2_ = auVar41._12_2_;
      auVar27._12_2_ = auVar42._14_2_;
      auVar27._0_12_ = auVar25;
      auVar27._14_2_ = auVar41._14_2_;
      auVar42 = psraw(auVar30,0xf);
      auVar50._0_12_ = auVar30._0_12_;
      auVar50._12_2_ = (short)Var7;
      auVar50._14_2_ = auVar42._6_2_;
      auVar49._12_4_ = auVar50._12_4_;
      auVar49._0_10_ = auVar30._0_10_;
      auVar49._10_2_ = auVar42._4_2_;
      auVar48._10_6_ = auVar49._10_6_;
      auVar48._0_8_ = auVar30._0_8_;
      auVar48._8_2_ = auVar6._0_2_;
      auVar8._4_8_ = auVar48._8_8_;
      auVar8._2_2_ = auVar42._2_2_;
      auVar8._0_2_ = auVar5._0_2_;
      iVar28 = CONCAT22(auVar42._8_2_,auVar31._8_2_);
      auVar29._0_8_ = CONCAT26(auVar42._10_2_,CONCAT24(auVar32._10_2_,iVar28));
      auVar29._8_2_ = auVar34._12_2_;
      auVar29._10_2_ = auVar42._12_2_;
      auVar37._12_2_ = auVar35._14_2_;
      auVar37._0_12_ = auVar29;
      auVar37._14_2_ = auVar42._14_2_;
      iVar11 = iVar11 - (iVar21 + CONCAT22(auVar41._0_2_,uVar19) +
                        iVar28 + CONCAT22(auVar42._0_2_,auVar30._0_2_));
      iVar38 = iVar38 - ((int)((ulong)auVar25._0_8_ >> 0x20) + auVar43._4_4_ +
                        (int)((ulong)auVar29._0_8_ >> 0x20) + auVar8._0_4_);
      iVar39 = iVar39 - (auVar25._8_4_ + auVar45._8_4_ + auVar29._8_4_ + auVar48._8_4_);
      iVar40 = iVar40 - (auVar27._12_4_ + auVar46._12_4_ + auVar37._12_4_ + auVar49._12_4_);
    } while (pauVar12 != param_2 + (uVar17 >> 4));
    uVar15 = uVar15 + iVar11 + iVar39 + iVar38 + iVar40;
    if ((uVar9 & 0xf000000) != 0) {
      uVar16 = uVar2 & 0xfffffff0 | uVar3 | uVar4 | uVar16;
      goto LAB_0041a5aa;
    }
  }
  if (uVar15 == 0) {
    uVar14 = (ulong)(uVar17 + 1);
    pauVar12 = (undefined1 (*) [16])(*param_2 + uVar18);
  }
  else {
    uVar14 = 1;
    pauVar12 = param_2;
  }
  (*pauVar12)[0] = 0;
  (*param_2)[uVar14] = 0;
  iVar11 = iVar10;
LAB_0041a3b1:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar11;
}

