
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140044880(longlong param_1,longlong param_2)

{
  ulonglong *puVar1;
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
  short sVar14;
  short sVar15;
  char cVar23;
  char cVar22;
  char cVar21;
  char cVar20;
  char cVar19;
  char cVar18;
  char cVar17;
  char cVar16;
  char cVar24;
  char cVar25;
  char cVar26;
  char cVar27;
  undefined1 auVar28 [15];
  undefined1 auVar29 [15];
  undefined1 auVar30 [15];
  undefined1 auVar31 [15];
  undefined1 auVar32 [15];
  undefined1 auVar33 [15];
  undefined1 auVar34 [15];
  undefined1 auVar35 [15];
  undefined1 auVar36 [15];
  undefined1 auVar37 [15];
  undefined1 auVar38 [12];
  unkbyte10 Var39;
  undefined1 auVar40 [12];
  undefined1 auVar41 [12];
  int iVar42;
  ulonglong uVar43;
  void *pvVar44;
  char cVar45;
  longlong lVar46;
  char cVar47;
  char cVar48;
  ulonglong _NewSize;
  char cVar49;
  ulonglong uVar50;
  char cVar51;
  char cVar52;
  undefined4 uVar53;
  undefined1 auVar54 [16];
  undefined1 auVar60 [16];
  undefined1 auVar59 [16];
  undefined1 auVar58 [16];
  undefined1 auVar57 [16];
  undefined1 auVar56 [16];
  undefined1 auVar55 [16];
  undefined1 auVar61 [16];
  undefined1 auVar62 [16];
  undefined1 auVar63 [16];
  undefined1 auVar64 [16];
  undefined1 auVar65 [16];
  undefined1 in_XMM3 [16];
  undefined1 auVar66 [16];
  undefined1 auVar69 [16];
  undefined1 auVar68 [16];
  undefined1 auVar67 [16];
  undefined1 auVar70 [16];
  undefined1 in_XMM5 [16];
  undefined1 auVar73 [16];
  undefined1 auVar72 [16];
  undefined1 auVar71 [16];
  undefined1 local_a8 [16];
  unkbyte10 Stack_98;
  undefined6 local_8e;
  unkbyte10 Stack_88;
  ulonglong local_78;
  undefined2 local_70;
  undefined1 local_68 [16];
  
  if (0x13 < *(ulonglong *)(param_1 + 0x18)) {
    puVar1 = *(ulonglong **)(param_1 + 0x10);
    cVar45 = -0x57;
    if ((int)*(char *)((longlong)puVar1 + 0xd) - 0x30U < 10) {
      cVar45 = -0x30;
    }
    cVar47 = -0x57;
    if ((int)*(char *)((longlong)puVar1 + 0xf) - 0x30U < 10) {
      cVar47 = -0x30;
    }
    cVar48 = -0x57;
    if ((int)*(char *)((longlong)puVar1 + 9) - 0x30U < 10) {
      cVar48 = -0x30;
    }
    cVar51 = -0x57;
    if ((int)*(char *)((longlong)puVar1 + 0xb) - 0x30U < 10) {
      cVar51 = -0x30;
    }
    cVar52 = -0x57;
    if ((int)*(char *)((longlong)puVar1 + 0x11) - 0x30U < 10) {
      cVar52 = -0x30;
    }
    cVar49 = -0x57;
    if ((int)*(char *)((longlong)puVar1 + 0x13) - 0x30U < 10) {
      cVar49 = -0x30;
    }
    uVar50 = *puVar1;
    auVar54._8_8_ = 0;
    auVar54._0_8_ = uVar50;
    auVar66 = pshuflw(in_XMM3,auVar54,0x1b);
    auVar28._8_6_ = 0;
    auVar28._0_8_ = uVar50;
    auVar28[0xe] = (char)(uVar50 >> 0x38);
    auVar29._8_4_ = 0;
    auVar29._0_8_ = uVar50;
    auVar29[0xc] = (char)(uVar50 >> 0x30);
    auVar29._13_2_ = auVar28._13_2_;
    auVar30._8_4_ = 0;
    auVar30._0_8_ = uVar50;
    auVar30._12_3_ = auVar29._12_3_;
    auVar31._8_2_ = 0;
    auVar31._0_8_ = uVar50;
    auVar31[10] = (char)(uVar50 >> 0x28);
    auVar31._11_4_ = auVar30._11_4_;
    auVar32._8_2_ = 0;
    auVar32._0_8_ = uVar50;
    auVar32._10_5_ = auVar31._10_5_;
    auVar33[8] = (char)(uVar50 >> 0x20);
    auVar33._0_8_ = uVar50;
    auVar33._9_6_ = auVar32._9_6_;
    auVar35._7_8_ = 0;
    auVar35._0_7_ = auVar33._8_7_;
    auVar36._1_8_ = SUB158(auVar35 << 0x40,7);
    auVar36[0] = (char)(uVar50 >> 0x18);
    auVar36._9_6_ = 0;
    auVar37._1_10_ = SUB1510(auVar36 << 0x30,5);
    auVar37[0] = (char)(uVar50 >> 0x10);
    auVar37._11_4_ = 0;
    auVar34[2] = (char)(uVar50 >> 8);
    auVar34._0_2_ = (ushort)uVar50;
    auVar34._3_12_ = SUB1512(auVar37 << 0x20,3);
    auVar64._0_2_ = (ushort)uVar50 & 0xff;
    auVar64._2_13_ = auVar34._2_13_;
    auVar64[0xf] = 0;
    auVar54 = pshuflw(auVar64,auVar64,0xe7);
    auVar54 = pshufhw(auVar54,auVar54,0xe7);
    sVar2 = auVar54._8_2_;
    cVar24 = auVar54[8];
    cVar16 = (0 < sVar2) * (sVar2 < 0x100) * cVar24 - (0xff < sVar2);
    sVar4 = auVar54._10_2_;
    cVar25 = auVar54[10];
    cVar17 = (0 < sVar4) * (sVar4 < 0x100) * cVar25 - (0xff < sVar4);
    sVar6 = auVar54._0_2_;
    cVar26 = auVar54[0];
    cVar18 = (0 < sVar6) * (sVar6 < 0x100) * cVar26 - (0xff < sVar6);
    sVar8 = auVar54._2_2_;
    cVar27 = auVar54[2];
    cVar19 = (0 < sVar8) * (sVar8 < 0x100) * cVar27 - (0xff < sVar8);
    cVar20 = (0 < sVar2) * (sVar2 < 0x100) * cVar24 - (0xff < sVar2);
    cVar21 = (0 < sVar4) * (sVar4 < 0x100) * cVar25 - (0xff < sVar4);
    sVar12 = auVar54._12_2_;
    cVar22 = (0 < sVar12) * (sVar12 < 0x100) * auVar54[0xc] - (0xff < sVar12);
    sVar14 = auVar54._14_2_;
    cVar23 = (0 < sVar14) * (sVar14 < 0x100) * auVar54[0xe] - (0xff < sVar14);
    auVar60._0_14_ = auVar54._0_14_;
    auVar60[0xe] = auVar54[7];
    auVar60[0xf] = cVar23;
    auVar59._14_2_ = auVar60._14_2_;
    auVar59._0_13_ = auVar54._0_13_;
    auVar59[0xd] = cVar22;
    auVar58._13_3_ = auVar59._13_3_;
    auVar58._0_12_ = auVar54._0_12_;
    auVar58[0xc] = auVar54[6];
    auVar57._12_4_ = auVar58._12_4_;
    auVar57._0_11_ = auVar54._0_11_;
    auVar57[0xb] = cVar21;
    auVar56._11_5_ = auVar57._11_5_;
    auVar56._0_10_ = auVar54._0_10_;
    auVar56[10] = auVar54[5];
    auVar55._10_6_ = auVar56._10_6_;
    auVar55._0_9_ = auVar54._0_9_;
    auVar55[9] = cVar20;
    auVar70._9_7_ = auVar55._9_7_;
    auVar70._0_8_ = auVar54._0_8_;
    auVar70[8] = auVar54[4];
    Var39 = CONCAT91(CONCAT81(auVar70._8_8_,cVar19),auVar54[3]);
    auVar38._2_10_ = Var39;
    auVar38[1] = cVar18;
    auVar38[0] = cVar27;
    auVar65._4_12_ = auVar38;
    auVar65[3] = cVar17;
    auVar65[2] = auVar54[1];
    auVar65._0_2_ = sVar6;
    auVar73._0_12_ = in_XMM5._0_12_;
    auVar73._12_2_ = in_XMM5._6_2_;
    auVar73._14_2_ = (short)Var39;
    auVar72._12_4_ = auVar73._12_4_;
    auVar72._0_10_ = in_XMM5._0_10_;
    auVar72._10_2_ = auVar38._0_2_;
    auVar71._10_6_ = auVar72._10_6_;
    auVar71._0_8_ = in_XMM5._0_8_;
    auVar71._8_2_ = in_XMM5._4_2_;
    auVar40._4_8_ = auVar71._8_8_;
    auVar40._2_2_ = auVar65._2_2_;
    auVar40._0_2_ = in_XMM5._2_2_;
    auVar63._0_4_ =
         -(uint)((int)(((int)CONCAT11(cVar16,cVar26) >> 8) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar63._4_4_ = -(uint)((int)((auVar40._0_4_ >> 0x18) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar63._8_4_ = -(uint)((int)((auVar71._8_4_ >> 0x18) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar63._12_4_ = -(uint)((int)((auVar72._12_4_ >> 0x18) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar64 = packssdw(auVar63,auVar63);
    auVar64 = packsswb(auVar64,auVar64);
    auVar65 = auVar64 & _DAT_1400609a0 | ~auVar64 & _DAT_140060990;
    auVar70 = _DAT_1400609b0 & auVar66;
    sVar3 = auVar70._0_2_;
    sVar5 = auVar70._2_2_;
    sVar7 = auVar70._4_2_;
    sVar9 = auVar70._6_2_;
    sVar10 = auVar70._8_2_;
    sVar11 = auVar70._10_2_;
    sVar13 = auVar70._12_2_;
    sVar15 = auVar70._14_2_;
    auVar64 = psllw(auVar66,8);
    auVar69._0_12_ = auVar64._0_12_;
    auVar69._12_2_ = auVar64._6_2_;
    auVar69._14_2_ = auVar64._6_2_;
    auVar68._12_4_ = auVar69._12_4_;
    auVar68._0_10_ = auVar64._0_10_;
    auVar68._10_2_ = auVar64._4_2_;
    auVar67._10_6_ = auVar68._10_6_;
    auVar67._0_8_ = auVar64._0_8_;
    auVar67._8_2_ = auVar64._4_2_;
    auVar41._4_8_ = auVar67._8_8_;
    auVar41._2_2_ = auVar64._2_2_;
    auVar41._0_2_ = auVar64._2_2_;
    auVar66._0_4_ = -(uint)((int)(((int)auVar64._0_2_ >> 8) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar66._4_4_ = -(uint)((int)((auVar41._0_4_ >> 0x18) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar66._8_4_ = -(uint)((int)((auVar67._8_4_ >> 0x18) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar66._12_4_ = -(uint)((int)((auVar68._12_4_ >> 0x18) - 0x30U ^ 0x80000000) < -0x7ffffff6);
    auVar64 = packssdw(auVar66,auVar66);
    auVar64 = packsswb(auVar64,auVar64);
    auVar64 = ~auVar64 & _DAT_1400609c0;
    auVar61[0] = auVar64[0] + ((0 < sVar3) * (sVar3 < 0x100) * auVar70[0] - (0xff < sVar3));
    auVar61[1] = auVar64[1] + ((0 < sVar5) * (sVar5 < 0x100) * auVar70[2] - (0xff < sVar5));
    auVar61[2] = auVar64[2] + ((0 < sVar7) * (sVar7 < 0x100) * auVar70[4] - (0xff < sVar7));
    auVar61[3] = auVar64[3] + ((0 < sVar9) * (sVar9 < 0x100) * auVar70[6] - (0xff < sVar9));
    auVar61[4] = auVar64[4] + ((0 < sVar10) * (sVar10 < 0x100) * auVar70[8] - (0xff < sVar10));
    auVar61[5] = auVar64[5] + ((0 < sVar11) * (sVar11 < 0x100) * auVar70[10] - (0xff < sVar11));
    auVar61[6] = auVar64[6] + ((0 < sVar13) * (sVar13 < 0x100) * auVar70[0xc] - (0xff < sVar13));
    auVar61[7] = auVar64[7] + ((0 < sVar15) * (sVar15 < 0x100) * auVar70[0xe] - (0xff < sVar15));
    auVar61[8] = auVar64[8] + ((0 < sVar3) * (sVar3 < 0x100) * auVar70[0] - (0xff < sVar3));
    auVar61[9] = auVar64[9] + ((0 < sVar5) * (sVar5 < 0x100) * auVar70[2] - (0xff < sVar5));
    auVar61[10] = auVar64[10] + ((0 < sVar7) * (sVar7 < 0x100) * auVar70[4] - (0xff < sVar7));
    auVar61[0xb] = auVar64[0xb] + ((0 < sVar9) * (sVar9 < 0x100) * auVar70[6] - (0xff < sVar9));
    auVar61[0xc] = auVar64[0xc] + ((0 < sVar10) * (sVar10 < 0x100) * auVar70[8] - (0xff < sVar10));
    auVar61[0xd] = auVar64[0xd] + ((0 < sVar11) * (sVar11 < 0x100) * auVar70[10] - (0xff < sVar11));
    auVar61[0xe] = auVar64[0xe] + ((0 < sVar13) * (sVar13 < 0x100) * auVar70[0xc] - (0xff < sVar13))
    ;
    auVar61[0xf] = auVar64[0xf] + ((0 < sVar15) * (sVar15 < 0x100) * auVar70[0xe] - (0xff < sVar15))
    ;
    auVar64 = psllw(auVar61,4);
    auVar64 = auVar64 & _DAT_1400609d0;
    uVar53 = CONCAT13(auVar64[3] + auVar65[3] + cVar19,
                      CONCAT12(auVar64[2] + auVar65[2] + cVar18,
                               CONCAT11(auVar64[1] + auVar65[1] + cVar17,
                                        auVar64[0] + auVar65[0] + cVar16)));
    auVar62._0_7_ =
         CONCAT16(auVar64[6] + auVar65[6] + cVar22,
                  CONCAT15(auVar64[5] + auVar65[5] + cVar21,
                           CONCAT14(auVar64[4] + auVar65[4] + cVar20,uVar53)));
    auVar62[7] = auVar64[7] + auVar65[7] + cVar23;
    auVar62[8] = auVar64[8] + auVar65[8] + ((0 < sVar2) * (sVar2 < 0x100) * cVar24 - (0xff < sVar2))
    ;
    auVar62[9] = auVar64[9] + auVar65[9] + ((0 < sVar4) * (sVar4 < 0x100) * cVar25 - (0xff < sVar4))
    ;
    auVar62[10] = auVar64[10] +
                  auVar65[10] + ((0 < sVar6) * (sVar6 < 0x100) * cVar26 - (0xff < sVar6));
    auVar62[0xb] = auVar64[0xb] +
                   auVar65[0xb] + ((0 < sVar8) * (sVar8 < 0x100) * cVar27 - (0xff < sVar8));
    auVar62[0xc] = auVar64[0xc] +
                   auVar65[0xc] + ((0 < sVar2) * (sVar2 < 0x100) * cVar24 - (0xff < sVar2));
    auVar62[0xd] = auVar64[0xd] +
                   auVar65[0xd] + ((0 < sVar4) * (sVar4 < 0x100) * cVar25 - (0xff < sVar4));
    auVar62[0xe] = auVar64[0xe] +
                   auVar65[0xe] + ((0 < sVar12) * (sVar12 < 0x100) * auVar54[0xc] - (0xff < sVar12))
    ;
    auVar62[0xf] = auVar64[0xf] +
                   auVar65[0xf] + ((0 < sVar14) * (sVar14 < 0x100) * auVar54[0xe] - (0xff < sVar14))
    ;
    local_68._2_2_ = SUB42((uint)uVar53 >> 0x10,0);
    local_78 = ((ulonglong)auVar62._0_7_ & 0xff) << 0x30 |
               (((ulonglong)auVar62._0_7_ & 0xff00) >> 8) << 0x38 |
               (ulonglong)
               (byte)(((9 < (int)*(char *)((longlong)puVar1 + 0xc) - 0x30U) * '\t' +
                      *(char *)((longlong)puVar1 + 0xc)) * '\x10' +
                     cVar45 + *(char *)((longlong)puVar1 + 0xd)) << 0x18 |
               (ulonglong)
               (byte)(((9 < (int)(char)puVar1[2] - 0x30U) * '\t' + (char)puVar1[2]) * '\x10' +
                     cVar52 + *(char *)((longlong)puVar1 + 0x11)) << 8 |
               (ulonglong)
               (byte)(((9 < (int)*(char *)((longlong)puVar1 + 0xe) - 0x30U) * '\t' +
                      *(char *)((longlong)puVar1 + 0xe)) * '\x10' +
                     cVar47 + *(char *)((longlong)puVar1 + 0xf)) << 0x10 |
               (ulonglong)
               (byte)(((9 < (int)(char)puVar1[1] - 0x30U) * '\t' + (char)puVar1[1]) * '\x10' +
                     cVar48 + *(char *)((longlong)puVar1 + 9)) << 0x28 |
               (ulonglong)
               (byte)(((9 < (int)*(char *)((longlong)puVar1 + 10) - 0x30U) * '\t' +
                      *(char *)((longlong)puVar1 + 10)) * '\x10' +
                     cVar51 + *(char *)((longlong)puVar1 + 0xb)) << 0x20 |
               (ulonglong)
               (byte)(((9 < (int)*(char *)((longlong)puVar1 + 0x12) - 0x30U) * '\t' +
                      *(char *)((longlong)puVar1 + 0x12)) * '\x10' +
                     cVar49 + *(char *)((longlong)puVar1 + 0x13));
    Stack_88 = SUB1610((undefined1  [16])0x0,6);
    Stack_98 = SUB1610((undefined1  [16])0x0,0);
    local_8e = 0;
    local_a8 = (undefined1  [16])0x0;
    local_70 = local_68._2_2_;
    local_68 = auVar62;
    iVar42 = FUN_140036880(local_a8,0x2a,&DAT_1400622a0,&local_78);
    if (iVar42 != 0) {
      uVar50 = (ulonglong)iVar42;
      lVar46 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar46 + uVar50) {
        uVar43 = lVar46 + uVar50 + 0x3e0;
        _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
        if (_NewSize <= uVar43) {
          _NewSize = uVar43;
        }
        *(ulonglong *)(param_2 + 0x18) = _NewSize;
        pvVar44 = realloc(*(void **)(param_2 + 8),_NewSize);
        *(void **)(param_2 + 8) = pvVar44;
        if (pvVar44 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
          abort();
        }
        lVar46 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar44 = *(void **)(param_2 + 8);
      }
      FUN_140010230((undefined8 *)(lVar46 + (longlong)pvVar44),(undefined8 *)local_a8,uVar50);
      *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar50;
    }
  }
  return;
}

