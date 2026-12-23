
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int __cdecl __popcountdi2(long64 param_1)

{
  char cVar1;
  ushort uVar2;
  undefined4 uVar3;
  undefined6 uVar4;
  undefined8 uVar5;
  undefined1 auVar6 [12];
  undefined1 auVar7 [12];
  char cVar13;
  char cVar15;
  char cVar17;
  char cVar19;
  byte bVar20;
  undefined1 auVar8 [14];
  undefined1 auVar9 [14];
  undefined1 auVar10 [16];
  byte bVar12;
  byte bVar14;
  byte bVar16;
  byte bVar18;
  undefined1 auVar11 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  
  auVar21._0_2_ = (ushort)param_1 >> 1;
  auVar21._2_2_ = (ushort)((ulonglong)param_1 >> 0x10) >> 1;
  auVar21._4_2_ = (ushort)((ulonglong)param_1 >> 0x20) >> 1;
  auVar21._6_2_ = (ushort)((ulonglong)param_1 >> 0x31);
  auVar21._8_8_ = 0;
  auVar21 = auVar21 & _DAT_00438df0;
  uVar2 = CONCAT11((char)((ulonglong)param_1 >> 8) - auVar21[1],(char)param_1 - auVar21[0]);
  uVar3 = CONCAT13((char)((ulonglong)param_1 >> 0x18) - auVar21[3],
                   CONCAT12((char)((ulonglong)param_1 >> 0x10) - auVar21[2],uVar2));
  uVar4 = CONCAT15((char)((ulonglong)param_1 >> 0x28) - auVar21[5],
                   CONCAT14((char)((ulonglong)param_1 >> 0x20) - auVar21[4],uVar3));
  uVar5 = CONCAT17((char)((ulonglong)param_1 >> 0x38) - auVar21[7],
                   CONCAT16((char)((ulonglong)param_1 >> 0x30) - auVar21[6],uVar4));
  auVar6._0_10_ = CONCAT19(-auVar21[9],CONCAT18(-auVar21[8],uVar5));
  auVar6[10] = -auVar21[10];
  auVar6[0xb] = -auVar21[0xb];
  auVar8[0xc] = -auVar21[0xc];
  auVar8._0_12_ = auVar6;
  auVar8[0xd] = -auVar21[0xd];
  auVar23[0xe] = -auVar21[0xe];
  auVar23._0_14_ = auVar8;
  auVar23[0xf] = -auVar21[0xf];
  auVar10._0_2_ = uVar2 >> 2;
  auVar10._2_2_ = (ushort)((uint)uVar3 >> 0x12);
  auVar10._4_2_ = (ushort)((uint6)uVar4 >> 0x22);
  auVar10._6_2_ = (ushort)((ulonglong)uVar5 >> 0x32);
  auVar10._8_2_ = (ushort)((unkuint10)auVar6._0_10_ >> 0x42);
  auVar10._10_2_ = auVar6._10_2_ >> 2;
  auVar10._12_2_ = auVar8._12_2_ >> 2;
  auVar10._14_2_ = auVar23._14_2_ >> 2;
  auVar23 = auVar23 & _DAT_00438e00;
  auVar10 = auVar10 & _DAT_00438e00;
  cVar1 = auVar10[0] + auVar23[0];
  bVar12 = auVar10[1] + auVar23[1];
  uVar2 = CONCAT11(bVar12,cVar1);
  cVar13 = auVar10[2] + auVar23[2];
  bVar14 = auVar10[3] + auVar23[3];
  uVar3 = CONCAT13(bVar14,CONCAT12(cVar13,uVar2));
  cVar15 = auVar10[4] + auVar23[4];
  bVar16 = auVar10[5] + auVar23[5];
  uVar4 = CONCAT15(bVar16,CONCAT14(cVar15,uVar3));
  cVar17 = auVar10[6] + auVar23[6];
  bVar18 = auVar10[7] + auVar23[7];
  uVar5 = CONCAT17(bVar18,CONCAT16(cVar17,uVar4));
  cVar19 = auVar10[8] + auVar23[8];
  bVar20 = auVar10[9] + auVar23[9];
  auVar7._0_10_ = CONCAT19(bVar20,CONCAT18(cVar19,uVar5));
  auVar7[10] = auVar10[10] + auVar23[10];
  auVar7[0xb] = auVar10[0xb] + auVar23[0xb];
  auVar9[0xc] = auVar10[0xc] + auVar23[0xc];
  auVar9._0_12_ = auVar7;
  auVar9[0xd] = auVar10[0xd] + auVar23[0xd];
  auVar11[0xe] = auVar10[0xe] + auVar23[0xe];
  auVar11._0_14_ = auVar9;
  auVar11[0xf] = auVar10[0xf] + auVar23[0xf];
  auVar22[0] = (char)(uVar2 >> 4) + cVar1;
  auVar22[1] = (bVar12 >> 4) + bVar12;
  auVar22[2] = (char)((uint)uVar3 >> 0x14) + cVar13;
  auVar22[3] = (bVar14 >> 4) + bVar14;
  auVar22[4] = (char)((uint6)uVar4 >> 0x24) + cVar15;
  auVar22[5] = (bVar16 >> 4) + bVar16;
  auVar22[6] = (char)((ulonglong)uVar5 >> 0x34) + cVar17;
  auVar22[7] = (bVar18 >> 4) + bVar18;
  auVar22[8] = (char)((unkuint10)auVar7._0_10_ >> 0x44) + cVar19;
  auVar22[9] = (bVar20 >> 4) + bVar20;
  auVar22[10] = (char)(auVar7._10_2_ >> 4) + auVar7[10];
  auVar22[0xb] = (auVar7[0xb] >> 4) + auVar7[0xb];
  auVar22[0xc] = (char)(auVar9._12_2_ >> 4) + auVar9[0xc];
  auVar22[0xd] = (auVar9[0xd] >> 4) + auVar9[0xd];
  auVar22[0xe] = (char)(auVar11._14_2_ >> 4) + auVar11[0xe];
  auVar22[0xf] = (auVar11[0xf] >> 4) + auVar11[0xf];
  auVar23 = psadbw((undefined1  [16])0x0,auVar22 & _DAT_00438e10);
  return auVar23._0_4_;
}

