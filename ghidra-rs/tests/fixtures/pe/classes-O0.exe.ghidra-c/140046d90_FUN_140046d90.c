
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140046d90(longlong param_1,longlong param_2)

{
  short sVar1;
  short sVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  short sVar7;
  short sVar8;
  short sVar9;
  short sVar10;
  short sVar11;
  short sVar12;
  short sVar13;
  char cVar20;
  char cVar19;
  char cVar18;
  char cVar17;
  char cVar16;
  char cVar15;
  char cVar14;
  undefined1 auVar21 [15];
  undefined1 auVar22 [15];
  undefined1 auVar23 [14];
  undefined1 auVar24 [15];
  undefined1 auVar25 [15];
  undefined1 auVar26 [15];
  undefined1 auVar27 [14];
  undefined1 auVar28 [14];
  undefined1 auVar29 [15];
  undefined1 auVar30 [14];
  undefined1 auVar31 [14];
  undefined1 auVar32 [15];
  undefined1 auVar33 [15];
  undefined1 auVar34 [15];
  undefined1 auVar35 [15];
  undefined1 auVar36 [15];
  undefined1 auVar37 [15];
  undefined1 auVar38 [15];
  undefined1 auVar39 [15];
  undefined1 auVar40 [14];
  unkbyte10 Var41;
  undefined1 auVar42 [12];
  ushort uVar43;
  undefined1 auVar44 [15];
  unkuint9 Var45;
  undefined1 auVar46 [15];
  undefined1 auVar47 [11];
  undefined1 auVar48 [15];
  undefined1 auVar49 [13];
  undefined1 auVar50 [14];
  undefined3 uVar51;
  uint uVar52;
  undefined5 uVar53;
  undefined1 auVar54 [12];
  undefined1 auVar55 [14];
  uint6 uVar56;
  int iVar57;
  ulonglong uVar58;
  void *pvVar59;
  longlong lVar60;
  ulonglong _NewSize;
  ulonglong uVar61;
  char cVar64;
  undefined2 uVar63;
  undefined4 uVar65;
  undefined1 in_XMM1 [16];
  undefined1 auVar62 [16];
  undefined1 auVar66 [12];
  undefined1 auVar67 [16];
  undefined1 auVar68 [16];
  undefined1 auVar77 [16];
  undefined1 auVar76 [16];
  undefined1 auVar75 [16];
  undefined1 auVar74 [16];
  undefined1 auVar73 [16];
  undefined1 auVar72 [16];
  undefined1 auVar71 [16];
  undefined1 auVar70 [16];
  undefined1 auVar69 [16];
  undefined1 auVar80 [16];
  undefined1 auVar79 [16];
  undefined1 auVar78 [16];
  undefined1 auVar81 [16];
  undefined1 auVar82 [16];
  undefined1 in_XMM3 [16];
  undefined1 auVar83 [16];
  undefined1 auVar84 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  
  if (7 < *(ulonglong *)(param_1 + 0x18)) {
    uVar61 = **(ulonglong **)(param_1 + 0x10);
    auVar67._8_8_ = 0;
    auVar67._0_8_ = uVar61;
    auVar67 = pshuflw(in_XMM1,auVar67,0xd8);
    auVar21._8_6_ = 0;
    auVar21._0_8_ = uVar61;
    auVar21[0xe] = (char)(uVar61 >> 0x38);
    auVar24._8_4_ = 0;
    auVar24._0_8_ = uVar61;
    auVar24[0xc] = (char)(uVar61 >> 0x30);
    auVar24._13_2_ = auVar21._13_2_;
    auVar25._8_4_ = 0;
    auVar25._0_8_ = uVar61;
    auVar25._12_3_ = auVar24._12_3_;
    auVar29._8_2_ = 0;
    auVar29._0_8_ = uVar61;
    auVar29[10] = (char)(uVar61 >> 0x28);
    auVar29._11_4_ = auVar25._11_4_;
    auVar32._8_2_ = 0;
    auVar32._0_8_ = uVar61;
    auVar32._10_5_ = auVar29._10_5_;
    auVar34[8] = (char)(uVar61 >> 0x20);
    auVar34._0_8_ = uVar61;
    auVar34._9_6_ = auVar32._9_6_;
    auVar37._7_8_ = 0;
    auVar37._0_7_ = auVar34._8_7_;
    auVar38._1_8_ = SUB158(auVar37 << 0x40,7);
    auVar38[0] = (char)(uVar61 >> 0x18);
    auVar38._9_6_ = 0;
    auVar39._1_10_ = SUB1510(auVar38 << 0x30,5);
    auVar39[0] = (char)(uVar61 >> 0x10);
    auVar39._11_4_ = 0;
    auVar35[2] = (char)(uVar61 >> 8);
    auVar35._0_2_ = (ushort)uVar61;
    auVar35._3_12_ = SUB1512(auVar39 << 0x20,3);
    auVar82._0_2_ = (ushort)uVar61 & 0xff;
    auVar82._2_13_ = auVar35._2_13_;
    auVar82[0xf] = 0;
    auVar68 = pshuflw(auVar82,auVar82,0xe7);
    auVar68 = pshufhw(auVar68,auVar68,0xe7);
    auVar70._0_4_ = auVar68._0_4_;
    auVar66._8_4_ = auVar68._8_4_;
    auVar84._12_4_ = auVar68._12_4_;
    auVar66._0_8_ = CONCAT44(auVar66._8_4_,auVar70._0_4_);
    auVar84._0_12_ = auVar66;
    auVar83 = pshuflw(in_XMM3,auVar84,0x8d);
    sVar1 = auVar83._0_2_;
    cVar14 = (0 < sVar1) * (sVar1 < 0x100) * auVar83[0] - (0xff < sVar1);
    sVar3 = auVar83._2_2_;
    cVar15 = (0 < sVar3) * (sVar3 < 0x100) * auVar83[2] - (0xff < sVar3);
    sVar5 = auVar83._4_2_;
    cVar16 = (0 < sVar5) * (sVar5 < 0x100) * auVar83[4] - (0xff < sVar5);
    sVar7 = auVar83._6_2_;
    cVar17 = (0 < sVar7) * (sVar7 < 0x100) * auVar83[6] - (0xff < sVar7);
    sVar9 = auVar83._8_2_;
    cVar18 = (0 < sVar9) * (sVar9 < 0x100) * auVar83[8] - (0xff < sVar9);
    sVar2 = auVar83._10_2_;
    cVar19 = (0 < sVar2) * (sVar2 < 0x100) * auVar83[10] - (0xff < sVar2);
    sVar2 = auVar83._12_2_;
    cVar20 = (0 < sVar2) * (sVar2 < 0x100) * auVar83[0xc] - (0xff < sVar2);
    sVar2 = auVar83._14_2_;
    cVar64 = (0 < sVar2) * (sVar2 < 0x100) * auVar83[0xe] - (0xff < sVar2);
    auVar77._0_14_ = auVar84._0_14_;
    auVar77[0xe] = auVar68[0xb];
    auVar77[0xf] = cVar64;
    auVar76._14_2_ = auVar77._14_2_;
    auVar76._0_13_ = auVar84._0_13_;
    auVar76[0xd] = cVar20;
    auVar75._13_3_ = auVar76._13_3_;
    auVar75[0xc] = auVar68[10];
    auVar75._0_12_ = auVar66;
    auVar74._12_4_ = auVar75._12_4_;
    auVar74._0_11_ = auVar66._0_11_;
    auVar74[0xb] = cVar19;
    auVar73._11_5_ = auVar74._11_5_;
    auVar73._0_10_ = auVar66._0_10_;
    auVar73[10] = auVar68[9];
    auVar72._10_6_ = auVar73._10_6_;
    auVar72._0_9_ = auVar66._0_9_;
    auVar72[9] = cVar18;
    auVar71._9_7_ = auVar72._9_7_;
    auVar71[8] = auVar68[8];
    auVar71._0_8_ = auVar66._0_8_;
    Var41 = CONCAT91(CONCAT81(auVar71._8_8_,cVar17),auVar68[3]);
    auVar70._6_10_ = Var41;
    auVar70[5] = cVar16;
    auVar70[4] = auVar68[2];
    auVar40._2_12_ = auVar70._4_12_;
    auVar40[1] = cVar15;
    auVar40[0] = auVar68[1];
    auVar69._0_2_ = CONCAT11(cVar14,auVar68[0]);
    auVar69._2_14_ = auVar40;
    uVar63 = (undefined2)Var41;
    auVar80._0_12_ = auVar69._0_12_;
    auVar80._12_2_ = uVar63;
    auVar80._14_2_ = uVar63;
    auVar79._12_4_ = auVar80._12_4_;
    auVar79._0_10_ = auVar69._0_10_;
    auVar79._10_2_ = auVar70._4_2_;
    auVar78._10_6_ = auVar79._10_6_;
    auVar78._0_8_ = auVar69._0_8_;
    auVar78._8_2_ = auVar70._4_2_;
    auVar42._4_8_ = auVar78._8_8_;
    auVar42._2_2_ = auVar40._0_2_;
    auVar42._0_2_ = auVar40._0_2_;
    auVar81._0_4_ = -(uint)(-0x7ffffff7 < (int)(((int)auVar69._0_2_ >> 8) - 0x30U ^ 0x80000000));
    auVar81._4_4_ = -(uint)(-0x7ffffff7 < (int)((auVar42._0_4_ >> 0x18) - 0x30U ^ 0x80000000));
    auVar81._8_4_ = -(uint)(-0x7ffffff7 < (int)((auVar78._8_4_ >> 0x18) - 0x30U ^ 0x80000000));
    auVar81._12_4_ = -(uint)(-0x7ffffff7 < (int)((auVar79._12_4_ >> 0x18) - 0x30U ^ 0x80000000));
    auVar68 = packssdw(auVar81,auVar81);
    auVar68 = packsswb(auVar68,auVar68);
    auVar82 = ~auVar68 & _DAT_140063930 | _DAT_140063920 & auVar68;
    auVar84 = _DAT_140063940 & auVar67;
    auVar67 = psllw(auVar67,8);
    auVar67 = psraw(auVar67,8);
    sVar2 = auVar84._0_2_;
    sVar4 = auVar84._2_2_;
    sVar6 = auVar84._4_2_;
    sVar8 = auVar84._6_2_;
    sVar10 = auVar84._8_2_;
    sVar11 = auVar84._10_2_;
    sVar12 = auVar84._12_2_;
    sVar13 = auVar84._14_2_;
    auVar68._0_2_ = -(ushort)(-0x7ff7 < (short)(auVar67._0_2_ - 0x30U ^ 0x8000));
    auVar68._2_2_ = -(ushort)(-0x7ff7 < (short)(auVar67._2_2_ - 0x30U ^ 0x8000));
    auVar68._4_2_ = -(ushort)(-0x7ff7 < (short)(auVar67._4_2_ - 0x30U ^ 0x8000));
    auVar68._6_2_ = -(ushort)(-0x7ff7 < (short)(auVar67._6_2_ - 0x30U ^ 0x8000));
    auVar68._8_2_ = -(ushort)(0 < (short)(auVar67._8_2_ ^ 0x8000));
    auVar68._10_2_ = -(ushort)(0 < (short)(auVar67._10_2_ ^ 0x8000));
    auVar68._12_2_ = -(ushort)(0 < (short)(auVar67._12_2_ ^ 0x8000));
    auVar68._14_2_ = -(ushort)(0 < (short)(auVar67._14_2_ ^ 0x8000));
    auVar67 = packsswb(auVar68,auVar68);
    auVar67 = auVar67 & _DAT_140063980;
    auVar62[0] = auVar67[0] + ((0 < sVar2) * (sVar2 < 0x100) * auVar84[0] - (0xff < sVar2));
    auVar62[1] = auVar67[1] + ((0 < sVar4) * (sVar4 < 0x100) * auVar84[2] - (0xff < sVar4));
    auVar62[2] = auVar67[2] + ((0 < sVar6) * (sVar6 < 0x100) * auVar84[4] - (0xff < sVar6));
    auVar62[3] = auVar67[3] + ((0 < sVar8) * (sVar8 < 0x100) * auVar84[6] - (0xff < sVar8));
    auVar62[4] = auVar67[4] + ((0 < sVar10) * (sVar10 < 0x100) * auVar84[8] - (0xff < sVar10));
    auVar62[5] = auVar67[5] + ((0 < sVar11) * (sVar11 < 0x100) * auVar84[10] - (0xff < sVar11));
    auVar62[6] = auVar67[6] + ((0 < sVar12) * (sVar12 < 0x100) * auVar84[0xc] - (0xff < sVar12));
    auVar62[7] = auVar67[7] + ((0 < sVar13) * (sVar13 < 0x100) * auVar84[0xe] - (0xff < sVar13));
    auVar62[8] = auVar67[8] + ((0 < sVar2) * (sVar2 < 0x100) * auVar84[0] - (0xff < sVar2));
    auVar62[9] = auVar67[9] + ((0 < sVar4) * (sVar4 < 0x100) * auVar84[2] - (0xff < sVar4));
    auVar62[10] = auVar67[10] + ((0 < sVar6) * (sVar6 < 0x100) * auVar84[4] - (0xff < sVar6));
    auVar62[0xb] = auVar67[0xb] + ((0 < sVar8) * (sVar8 < 0x100) * auVar84[6] - (0xff < sVar8));
    auVar62[0xc] = auVar67[0xc] + ((0 < sVar10) * (sVar10 < 0x100) * auVar84[8] - (0xff < sVar10));
    auVar62[0xd] = auVar67[0xd] + ((0 < sVar11) * (sVar11 < 0x100) * auVar84[10] - (0xff < sVar11));
    auVar62[0xe] = auVar67[0xe] + ((0 < sVar12) * (sVar12 < 0x100) * auVar84[0xc] - (0xff < sVar12))
    ;
    auVar62[0xf] = auVar67[0xf] + ((0 < sVar13) * (sVar13 < 0x100) * auVar84[0xe] - (0xff < sVar13))
    ;
    auVar67 = psllw(auVar62,4);
    auVar67 = auVar67 & _DAT_140063990;
    cVar64 = auVar67[7] + auVar82[7] + cVar64;
    uVar43 = CONCAT11(auVar67[8] +
                      auVar82[8] + ((0 < sVar1) * (sVar1 < 0x100) * auVar83[0] - (0xff < sVar1)),
                      cVar64);
    uVar51 = CONCAT12(auVar67[9] +
                      auVar82[9] + ((0 < sVar3) * (sVar3 < 0x100) * auVar83[2] - (0xff < sVar3)),
                      uVar43);
    uVar52 = CONCAT13(auVar67[10] +
                      auVar82[10] + ((0 < sVar5) * (sVar5 < 0x100) * auVar83[4] - (0xff < sVar5)),
                      uVar51);
    uVar53 = CONCAT14(auVar67[0xb] +
                      auVar82[0xb] + ((0 < sVar7) * (sVar7 < 0x100) * auVar83[6] - (0xff < sVar7)),
                      uVar52);
    auVar55[5] = auVar67[0xc] +
                 auVar82[0xc] + ((0 < sVar9) * (sVar9 < 0x100) * auVar83[8] - (0xff < sVar9));
    auVar55._0_5_ = uVar53;
    auVar55._6_8_ = 0;
    auVar22[0xe] = cVar64;
    auVar22._0_14_ = auVar55 << 0x38;
    auVar54._4_8_ = 0;
    auVar54._0_4_ = uVar52;
    auVar26._12_3_ =
         (int3)(CONCAT26(auVar22._13_2_,CONCAT15(auVar67[6] + auVar82[6] + cVar20,uVar53)) >> 0x28);
    auVar26._0_12_ = auVar54 << 0x38;
    auVar33._10_5_ =
         (int5)(CONCAT44(auVar26._11_4_,CONCAT13(auVar67[5] + auVar82[5] + cVar19,uVar51)) >> 0x18);
    auVar33._0_10_ = (unkuint10)uVar43 << 0x38;
    auVar44._7_8_ = 0;
    auVar44._0_7_ =
         (uint7)(CONCAT62(auVar33._9_6_,CONCAT11(auVar67[4] + auVar82[4] + cVar18,cVar64)) >> 8);
    Var45 = CONCAT81(SUB158(auVar44 << 0x40,7),auVar67[3] + auVar82[3] + cVar17);
    auVar46._9_6_ = 0;
    auVar46._0_9_ = Var45;
    auVar47._1_10_ = SUB1510(auVar46 << 0x30,5);
    auVar47[0] = auVar67[2] + auVar82[2] + cVar16;
    auVar48._11_4_ = 0;
    auVar48._0_11_ = auVar47;
    auVar49._1_12_ = SUB1512(auVar48 << 0x20,3);
    auVar49[0] = auVar67[1] + auVar82[1] + cVar15;
    auVar36[1] = 0;
    auVar36[0] = auVar67[0] + auVar82[0] + cVar14;
    auVar36._2_13_ = auVar49;
    uVar63 = (undefined2)Var45;
    auVar23._10_2_ = 0;
    auVar23._0_10_ = auVar36._0_10_;
    auVar23._12_2_ = uVar63;
    uVar56 = CONCAT42(auVar23._10_4_,auVar47._0_2_);
    auVar50._6_8_ = 0;
    auVar50._0_6_ = uVar56;
    auVar30._4_2_ = auVar49._0_2_;
    auVar30._0_4_ = auVar36._0_4_;
    auVar30._6_8_ = SUB148(auVar50 << 0x40,6);
    iVar57 = auVar36._0_4_ * 0x1000000;
    uVar65 = (undefined4)(((ulonglong)uVar56 & 0xffffffff) * 0x10000);
    auVar27._4_4_ = uVar65;
    auVar27._0_4_ = iVar57;
    auVar27._8_4_ = uVar65;
    auVar27._12_2_ = uVar63;
    auVar28._6_2_ = 0;
    auVar28._0_6_ = auVar27._8_6_;
    auVar31._4_4_ = auVar30._4_4_ * 0x100;
    auVar31._0_4_ = iVar57;
    auVar31._8_6_ = auVar27._8_6_;
    auVar28._8_4_ = uVar65;
    auVar28._12_2_ = uVar63;
    local_38 = (undefined1  [16])0x0;
    local_28 = 0;
    iVar57 = FUN_1400392d0(local_38,0x18,&DAT_140065190,
                           (double)(float)(SUB144(auVar28 | auVar31,4) | SUB144(auVar28 | auVar31,0)
                                          ));
    if (iVar57 != 0) {
      uVar61 = (ulonglong)iVar57;
      lVar60 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar60 + uVar61) {
        uVar58 = lVar60 + uVar61 + 0x3e0;
        _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
        if (_NewSize <= uVar58) {
          _NewSize = uVar58;
        }
        *(ulonglong *)(param_2 + 0x18) = _NewSize;
        pvVar59 = realloc(*(void **)(param_2 + 8),_NewSize);
        *(void **)(param_2 + 8) = pvVar59;
        if (pvVar59 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
          abort();
        }
        lVar60 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar59 = *(void **)(param_2 + 8);
      }
      FUN_140012c40((undefined8 *)(lVar60 + (longlong)pvVar59),(undefined8 *)local_38,uVar61);
      *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar61;
    }
  }
  return;
}

