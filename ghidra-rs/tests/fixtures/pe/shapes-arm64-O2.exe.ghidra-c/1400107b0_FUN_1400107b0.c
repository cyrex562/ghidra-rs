
void FUN_1400107b0(undefined1 (*param_1) [16],ulonglong *param_2)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  
  uVar5 = *param_2;
  uVar6 = param_2[1];
  if (((uVar6 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
    iVar3 = FUN_14001c208(uVar5,uVar6,uVar5,uVar6);
    if (iVar3 != 0) {
      param_2 = (ulonglong *)&DAT_140027988;
      goto LAB_1400108e8;
    }
    iVar3 = FUN_14001c208(uVar5,uVar6,0,0x7fff000000000000);
    if (iVar3 == 0) goto LAB_1400108e8;
  }
  iVar3 = FUN_14001c208(uVar5,uVar6,0,0);
  if (0 < iVar3) {
    iVar3 = FUN_14001c208(0x3ce5e31fe0609358,0x3ffee0fabfbc702a,uVar5,uVar6);
    if ((iVar3 < 0) &&
       (iVar3 = FUN_14001c208(uVar5,uVar6,0xd7d5b1a019e225ca,0x3fff1082b577d34e), iVar3 < 0)) {
      auVar14 = FUN_14001b110(uVar5,uVar6,0,0x3fff000000000000);
      uVar10 = auVar14._8_8_;
      uVar5 = auVar14._0_8_;
      auVar14 = FUN_14001c008(0,0x4000000000000000,uVar5,uVar10);
      auVar17 = FUN_140019514(0,0x3fff000000000000,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(0,0x4000000000000000,uVar5,uVar10);
      auVar14 = FUN_14001a698(auVar14._0_8_,auVar14._8_8_,auVar17._0_8_,auVar17._8_8_);
      uVar12 = auVar14._8_8_;
      uVar6 = auVar14._0_8_;
      auVar14 = FUN_14001a698(uVar6,uVar12,uVar6,uVar12);
      uVar7 = auVar14._8_8_;
      uVar13 = auVar14._0_8_;
      auVar18 = FUN_14001a698(uVar6,uVar12,uVar13,uVar7);
      auVar14 = FUN_1400221a8(uVar13,uVar7);
      auVar14 = FUN_140022bfc((ulonglong)
                              (auVar14._0_8_ *
                               (auVar14._0_8_ * 8.757839894876786e-08 + 3.898090687230025e-07) +
                              1.7671487851436388e-06));
      auVar14 = FUN_14001a698(uVar13,uVar7,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0xb0a95b2bbf1967a8,0x3fee11ac1e5a16d2,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(uVar13,uVar7,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0x13bb11e1461bee65,0x3ff0436e526a7ec7,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(uVar13,uVar7,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0xe65458a748456555,0x3ff28b4df2f3f047,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(uVar13,uVar7,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0x71550ca007cfb92e,0x3ff4fc3fa615105c,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(uVar13,uVar7,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0x8288555f769f5ce8,0x3ff763c62775250d,auVar14._0_8_,auVar14._8_8_);
      auVar19 = FUN_14001a698(auVar18._0_8_,auVar18._8_8_,0xecc6f1cf8e3f924d,0x3ffa287a7636f435);
      auVar18 = FUN_14001a698(auVar18._0_8_,auVar18._8_8_,uVar13,uVar7);
      auVar18 = FUN_14001a698(auVar18._0_8_,auVar18._8_8_,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_1400221a8(uVar5,uVar10);
      auVar15 = FUN_140022bfc(auVar14._0_8_);
      auVar16 = FUN_14001b110(uVar5,uVar10,auVar15._0_8_,auVar15._8_8_);
      auVar14 = FUN_1400221a8(uVar6,uVar12);
      auVar14 = FUN_140022bfc(auVar14._0_8_);
      uVar7 = auVar14._8_8_;
      uVar13 = auVar14._0_8_;
      auVar14 = FUN_14001b110(uVar5,uVar10,uVar13,uVar7);
      auVar14 = FUN_14001a698(0,0x4000000000000000,auVar14._0_8_,auVar14._8_8_);
      auVar15 = FUN_14001a698(uVar13,uVar7,auVar15._0_8_,auVar15._8_8_);
      auVar14 = FUN_14001b110(auVar14._0_8_,auVar14._8_8_,auVar15._0_8_,auVar15._8_8_);
      auVar15 = FUN_14001a698(uVar13,uVar7,auVar16._0_8_,auVar16._8_8_);
      auVar14 = FUN_14001b110(auVar14._0_8_,auVar14._8_8_,auVar15._0_8_,auVar15._8_8_);
      auVar14 = FUN_14001a698(auVar14._0_8_,auVar14._8_8_,auVar17._0_8_,auVar17._8_8_);
      auVar15 = FUN_14001a698(uVar13,uVar7,0xe000000000000000,0x3ffdbcb7b1526e50);
      auVar14 = FUN_14001a698(auVar14._0_8_,auVar14._8_8_,0xe000000000000000,0x3ffdbcb7b1526e50);
      auVar17 = FUN_14001a698(uVar6,uVar12,0x33dc323ee3460246,0x3fc695355baaafad);
      auVar14 = FUN_14001c008(auVar14._0_8_,auVar14._8_8_,auVar17._0_8_,auVar17._8_8_);
      auVar17 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar19._0_8_,auVar19._8_8_);
      auVar15 = FUN_14001b110(auVar15._0_8_,auVar15._8_8_,auVar17._0_8_,auVar17._8_8_);
      auVar19 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar19._0_8_,auVar19._8_8_);
      auVar14 = FUN_14001c008(auVar14._0_8_,auVar14._8_8_,auVar19._0_8_,auVar19._8_8_);
      auVar14 = FUN_14001c008(auVar14._0_8_,auVar14._8_8_,auVar18._0_8_,auVar18._8_8_);
    }
    else {
      if (uVar6 >> 0x30 == 0) {
        iVar3 = (int)LZCOUNT(uVar6);
        if (uVar6 == 0) {
          iVar3 = (int)LZCOUNT(uVar5) + 0x40;
        }
        uVar10 = uVar5 >> 1;
        uVar4 = iVar3 + 0x71;
        uVar1 = uVar4 & 0x7f;
        uVar12 = uVar5 << ((ulonglong)uVar1 & 0x3f);
        uVar11 = -uVar1 - 0x3ffe;
        uVar13 = uVar12;
        uVar5 = 0;
        if ((uVar4 & 0x40) == 0) {
          uVar13 = uVar6 << ((ulonglong)uVar1 & 0x3f) | uVar10 >> ((ulonglong)~uVar4 & 0x3f);
          uVar5 = uVar12;
        }
      }
      else {
        uVar13 = uVar6 & 0xffffffffffff;
        uVar11 = (ushort)(uVar6 >> 0x30) - 0x3fff;
      }
      uVar12 = uVar13 | 0x3fff000000000000;
      iVar3 = FUN_14001c208(uVar5,uVar13 | 0x3fff000000000000,uVar5,uVar13 | 0x3fff000000000000);
      uVar10 = uVar12 + 0x7000000000000;
      uVar6 = uVar5;
      if (((uVar12 ^ 0xffffffffffffffff) & 0x7ff8000000000000) == 0) {
        uVar6 = 0;
        uVar10 = uVar13 & 0x8000000000000000 | 0x7fff000000000000;
      }
      uVar7 = uVar12;
      uVar8 = uVar5;
      if ((uVar13 & 0x7fff000000000000 | 0x3fff000000000000) != 0x7fff000000000000) {
        uVar7 = uVar10;
        uVar8 = uVar6;
      }
      uVar6 = uVar12;
      uVar13 = uVar5;
      if (iVar3 == 0) {
        uVar6 = uVar7;
        uVar13 = uVar8;
      }
      auVar14 = FUN_14000f180(uVar13,uVar6);
      uVar13 = auVar14._8_8_;
      uVar6 = auVar14._0_8_;
      iVar3 = FUN_14001c208(uVar6,uVar13,uVar6,uVar13);
      if ((iVar3 == 0) && ((uVar13 & 0x7fff000000000000) != 0x7fff000000000000)) {
        lVar9 = SUB168(auVar14 << 1,8);
        uVar10 = uVar13 >> 0x30 & 0x7fff;
        iVar3 = (int)LZCOUNT(lVar9);
        if (lVar9 == 0) {
          iVar3 = (int)LZCOUNT(SUB168(auVar14 << 1,0)) + 0x40;
        }
        iVar3 = 0xf - iVar3;
        if (uVar10 != 0) {
          iVar3 = (int)uVar10;
        }
        if (iVar3 < 8) {
          if (iVar3 < -0x69) {
            auVar17._8_8_ = 0;
            auVar17._0_8_ = uVar13 & 0x8000000000000000;
            auVar14 = auVar17 << 0x40;
          }
          else {
            uVar10 = (uVar13 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar13 & 0x5555555555555555) << 1;
            uVar10 = (uVar10 & 0xcccccccccccccccc) >> 2 | (uVar10 & 0x3333333333333333) << 2;
            uVar10 = (uVar10 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar10 & 0xf0f0f0f0f0f0f0f) << 4;
            uVar10 = (uVar10 & 0xff00ff00ff00ff00) >> 8 | (uVar10 & 0xff00ff00ff00ff) << 8;
            uVar10 = (uVar10 & 0xffff0000ffff0000) >> 0x10 | (uVar10 & 0xffff0000ffff) << 0x10;
            uVar7 = (uVar6 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar6 & 0x5555555555555555) << 1;
            uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
            uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
            uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
            uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
            uVar4 = 8 - iVar3;
            if (6 < uVar4) {
              uVar4 = 7;
            }
            uVar4 = uVar4 + 0x7f;
            uVar1 = (uint)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20);
            if (uVar6 == 0) {
              uVar1 = (int)LZCOUNT(uVar10 >> 0x20 | uVar10 << 0x20) + 0x40;
            }
            uVar10 = 0x1000000000000;
            if (iVar3 < 1) {
              uVar10 = 0;
            }
            uVar10 = uVar10 | uVar13 & 0xffffffffffff;
            uVar8 = uVar10 >> ((ulonglong)uVar4 & 0x3f);
            bVar2 = (uVar4 & 0x40) == 0;
            uVar7 = uVar8;
            if (bVar2) {
              uVar7 = (uVar10 << 1) << ((ulonglong)~uVar4 & 0x3f) |
                      uVar6 >> ((ulonglong)uVar4 & 0x3f);
            }
            uVar10 = 0;
            if (bVar2) {
              uVar10 = uVar8;
            }
            if (uVar7 == 0xffffffffffffffff) {
              uVar10 = uVar10 + 1;
            }
            auVar14._8_8_ = uVar13 & 0x8000000000000000 | uVar10 >> 1;
            auVar14._0_8_ =
                 (uVar7 + 1 >> 1 | uVar10 << 0x3f) &
                 ((ulonglong)(uVar1 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
          }
        }
        else {
          auVar14._8_8_ = uVar13 + 0xfff9000000000000;
          auVar14._0_8_ = uVar6;
        }
      }
      uVar6 = FUN_14001f618(uVar6,uVar13);
      auVar17 = FUN_14001b110(uVar5,uVar12,auVar14._0_8_,auVar14._8_8_);
      auVar17 = FUN_14001c008(auVar17._0_8_,auVar17._8_8_,auVar17._0_8_,auVar17._8_8_);
      auVar14 = FUN_14001c008(uVar5,uVar12,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_140019514(auVar17._0_8_,auVar17._8_8_,auVar14._0_8_,auVar14._8_8_);
      uVar10 = auVar14._8_8_;
      uVar5 = auVar14._0_8_;
      auVar14 = FUN_14001a698(uVar5,uVar10,uVar5,uVar10);
      uVar12 = auVar14._8_8_;
      uVar13 = auVar14._0_8_;
      auVar14 = FUN_1400221a8(uVar13,uVar12);
      auVar14 = FUN_140022bfc((ulonglong)
                              (auVar14._0_8_ * 3.8556341504143176e-05 + 0.000188495868875432));
      auVar14 = FUN_14001a698(uVar13,uVar12,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0x784bbb08d2dbfdf0,0x3ff4fc3fa615105c,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(uVar13,uVar12,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0x8288552edd595489,0x3ff763c62775250d,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001a698(uVar13,uVar12,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(0xecc6f1cf8e3fffc3,0x3ffa287a7636f435,auVar14._0_8_,auVar14._8_8_);
      auVar17 = FUN_14001a698(uVar5,uVar10,uVar13,uVar12);
      auVar14 = FUN_14001a698(auVar17._0_8_,auVar17._8_8_,auVar14._0_8_,auVar14._8_8_);
      auVar18 = FUN_14001e058(uVar11);
      auVar17 = FUN_14001a698(auVar18._0_8_,auVar18._8_8_,0xef311f12b3580000,0x3ffd34413509f79f);
      lVar9 = uVar6 * 0x20;
      auVar17 = FUN_14001c008(auVar17._0_8_,auVar17._8_8_,*(ulonglong *)(&DAT_140026a18 + lVar9),
                              *(undefined8 *)(&DAT_140026a20 + lVar9));
      auVar18 = FUN_14001a698(auVar18._0_8_,auVar18._8_8_,0x18a87a3e69314bce,0x3f996f922f04d5a6);
      auVar18 = FUN_14001c008(auVar18._0_8_,auVar18._8_8_,*(ulonglong *)(&DAT_140026a28 + lVar9),
                              *(undefined8 *)(&DAT_140026a30 + lVar9));
      auVar19 = FUN_14001a698(uVar5,uVar10,0xe32a6ab7555f5a68,0x3ffdbcb7b1526e50);
      auVar14 = FUN_14001c008(auVar14._0_8_,auVar14._8_8_,auVar18._0_8_,auVar18._8_8_);
      auVar14 = FUN_14001c008(auVar19._0_8_,auVar19._8_8_,auVar14._0_8_,auVar14._8_8_);
    }
    auVar14 = FUN_14001c008(auVar17._0_8_,auVar17._8_8_,auVar14._0_8_,auVar14._8_8_);
    *param_1 = auVar14;
    return;
  }
  uVar4 = FUN_14001c160(uVar5,uVar6,0,0);
  param_2 = (ulonglong *)&DAT_1400279b0;
  if (0x7fffffff < uVar4) {
    param_2 = (ulonglong *)&DAT_140027988;
  }
LAB_1400108e8:
  uVar5 = *param_2;
  *(ulonglong *)(*param_1 + 8) = param_2[1];
  *(ulonglong *)*param_1 = uVar5;
  return;
}

