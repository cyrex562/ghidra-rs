
/* WARNING: Unknown calling convention */

f128 __divtf3(f128 a,f128 b)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  bool bVar34;
  ulong uVar35;
  ulong uVar36;
  ulong uVar37;
  ulong uVar38;
  ulong uVar39;
  ulong uVar40;
  ulong uVar41;
  ulong uVar42;
  ulong uVar43;
  ulong uVar44;
  ulong uVar45;
  long lVar46;
  ulong uVar47;
  uint uVar48;
  uint uVar49;
  int iVar50;
  int iVar51;
  ulong uVar52;
  ulong uVar53;
  ulong uVar54;
  ulong uVar55;
  ulong uVar56;
  int iVar57;
  long lVar58;
  ulong uVar59;
  ulong uVar60;
  ulong uVar61;
  ulong uVar62;
  ulong local_60;
  ulong uStack_58;
  ulong local_50;
  ulong uStack_48;
  
                    /* Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 implicitBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 exponentMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u128 quotientSign@[???]
                       Unresolved local var: u64 q127blo@[???]
                       Unresolved local var: u128 correction@[???]
                       Unresolved local var: u128 reciprocal@[???]
                       Unresolved local var: u64 q63b@[???]
                       Unresolved local var: u64 recip64@[???]
                       Unresolved local var: u64 correction64@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u64 cLo@[???]
                       Unresolved local var: u128 quotient@[???]
                       Unresolved local var: u128 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  local_50 = SUB168(a,0);
  uStack_48 = SUB168((undefined1  [16])a >> 0x40,0);
  local_60 = SUB168(b,0);
  uStack_58 = SUB168((undefined1  [16])b >> 0x40,0);
  uVar48 = SUB162((undefined1  [16])a >> 0x70,0) & 0x7fff;
  uVar52 = uStack_48 & 0xffffffffffff;
  uVar49 = SUB162((undefined1  [16])b >> 0x70,0) & 0x7fff;
  uVar44 = (uStack_58 ^ uStack_48) & 0x8000000000000000;
  uVar45 = uStack_58 & 0xffffffffffff;
  if ((0xffff8001 < uVar48 - 0x7fff) && (0xffff8001 < uVar49 - 0x7fff)) {
    iVar51 = 0;
LAB_010f540c:
    uVar47 = uVar45 | 0x1000000000000;
    uVar56 = local_60 >> 0x31;
    uVar35 = uVar56 | uVar47 << 0xf;
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r1@[???] */
    uVar38 = (uVar45 & 0x1fffffffe0000 | 0x1000000000000) >> 0x11;
                    /* Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
    uVar39 = local_60 >> 0x11 & 0xffffffff;
    uVar53 = 0x7504f333f9de6484 - uVar35;
    iVar51 = iVar51 + (uVar48 - uVar49);
    auVar2._8_8_ = 0;
    auVar2._0_8_ = uVar35;
    auVar12._8_8_ = 0;
    auVar12._0_8_ = uVar53;
    lVar58 = SUB168(auVar2 * auVar12,8);
    auVar3._8_8_ = 0;
    auVar3._0_8_ = -lVar58;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = uVar53;
    uVar53 = -(lVar58 * uVar53) >> 0x3f | SUB168(auVar3 * auVar13,8) << 1;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar53;
    auVar14._8_8_ = 0;
    auVar14._0_8_ = uVar35;
    lVar58 = SUB168(auVar4 * auVar14,8);
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar53;
    auVar15._8_8_ = 0;
    auVar15._0_8_ = -lVar58;
    uVar53 = -(lVar58 * uVar53) >> 0x3f | SUB168(auVar5 * auVar15,8) << 1;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar53;
    auVar16._8_8_ = 0;
    auVar16._0_8_ = uVar35;
    lVar58 = SUB168(auVar6 * auVar16,8);
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar53;
    auVar17._8_8_ = 0;
    auVar17._0_8_ = -lVar58;
    uVar53 = -(lVar58 * uVar53) >> 0x3f | SUB168(auVar7 * auVar17,8) << 1;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar53;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = uVar35;
    lVar58 = SUB168(auVar8 * auVar18,8);
    auVar9._8_8_ = 0;
    auVar9._0_8_ = uVar53;
    auVar19._8_8_ = 0;
    auVar19._0_8_ = -lVar58;
    uVar53 = -(lVar58 * uVar53) >> 0x3f | SUB168(auVar9 * auVar19,8) << 1;
    auVar10._8_8_ = 0;
    auVar10._0_8_ = uVar53;
    auVar20._8_8_ = 0;
    auVar20._0_8_ = uVar35;
    lVar58 = SUB168(auVar10 * auVar20,8);
    auVar11._8_8_ = 0;
    auVar11._0_8_ = uVar53;
    auVar21._8_8_ = 0;
    auVar21._0_8_ = -lVar58;
    uVar54 = (-(lVar58 * uVar53) >> 0x3f | SUB168(auVar11 * auVar21,8) << 1) - 1;
    uVar59 = uVar54 >> 0x20;
    uVar37 = uVar54 & 0xffffffff;
    uVar36 = (uVar54 & 0xffffffff) * (uVar56 | (uVar45 & 0x1ffff) << 0xf);
    uVar41 = uVar37 * uVar38;
    uVar42 = uVar59 * (uVar56 | (uVar45 & 0x1ffff) << 0xf);
    uVar43 = uVar37 * uVar39;
    uVar60 = uVar59 * (local_60 << 0xf & 0xffffffff);
    uVar56 = uVar42 + uVar41;
    uVar39 = uVar59 * uVar39;
    uVar35 = uVar60 + uVar43;
    uVar53 = uVar39 + uVar36;
    uVar43 = uVar35 >> 0x20 | (ulong)CARRY8(uVar60,uVar43) << 0x20;
    uVar39 = (ulong)CARRY8(uVar39,uVar36);
    uVar36 = uVar53 + uVar43;
    if (CARRY8(uVar53,uVar43)) {
      uVar39 = uVar39 + 1;
    }
    uVar53 = uVar56 << 0x20;
    uVar43 = uVar36 + uVar53;
    if (CARRY8(uVar36,uVar53)) {
      uVar39 = uVar39 + 1;
    }
    bVar34 = CARRY8((uVar54 & 0xffffffff) * (local_60 << 0xf & 0xffffffff),uVar35 << 0x20);
    lVar58 = uVar43 + bVar34;
    uVar60 = -lVar58;
    uVar38 = -((uVar56 >> 0x20 | (ulong)CARRY8(uVar42,uVar41) << 0x20) + uVar59 * uVar38 + uVar39 +
               (ulong)CARRY8(uVar43,(ulong)bVar34) + (ulong)(lVar58 != 0));
                    /* Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
                    /* Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r1@[???] */
    uVar53 = (uVar60 & 0xffffffff) * uVar59;
    uVar41 = (uVar38 & 0xffffffff) * uVar59;
    uVar42 = (uVar38 >> 0x20) * uVar37;
    uVar37 = (uVar60 >> 0x20) * uVar37;
    uVar36 = (uVar38 & 0xffffffff) * (uVar54 & 0xffffffff);
    uVar56 = uVar41 + uVar42;
    uVar39 = (uVar60 >> 0x20) * uVar59;
    uVar35 = uVar53 + uVar37;
    uVar37 = uVar35 >> 0x20 | (ulong)CARRY8(uVar53,uVar37) << 0x20;
    uVar53 = uVar39 + uVar36;
    uVar39 = (ulong)CARRY8(uVar39,uVar36);
    uVar36 = uVar53 + uVar37;
    if (CARRY8(uVar53,uVar37)) {
      uVar39 = uVar39 + 1;
    }
    uVar53 = uVar56 << 0x20;
    uVar37 = uVar36 + uVar53;
    if (CARRY8(uVar36,uVar53)) {
      uVar39 = uVar39 + 1;
    }
    bVar34 = CARRY8((uVar60 & 0xffffffff) * (uVar54 & 0xffffffff),uVar35 << 0x20);
                    /* Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u128 sum6@[???] */
    uVar36 = local_50 >> 0x3e;
    uVar43 = uVar52 << 2;
    uVar53 = uVar37 + bVar34;
    uVar60 = local_50 >> 0x1e & 0xffffffff;
    uVar35 = uVar53 - 2;
    uVar55 = uVar52 >> 0x1e & 0xffffffff | 0x40000;
    uVar40 = (uVar35 & 0xffffffff) * (uVar36 | uVar43 & 0xffffffff);
    uVar54 = uVar35 >> 0x20;
    uVar61 = local_50 << 2 & 0xffffffff;
    uVar41 = uVar39 + (uVar56 >> 0x20 | (ulong)CARRY8(uVar41,uVar42) << 0x20) +
                      (uVar38 >> 0x20) * uVar59 + (ulong)CARRY8(uVar37,(ulong)bVar34) + -1 +
             (ulong)(1 < uVar53);
    uVar53 = (uVar35 & 0xffffffff) * uVar55;
    uVar39 = (uVar35 & 0xffffffff) * uVar60;
    uVar59 = uVar36 | uVar43 & 0xffffffff;
    uVar62 = uVar41 >> 0x20;
    uVar42 = uVar54 * uVar61;
    uVar35 = uVar54 * uVar59;
    uVar61 = uVar61 * uVar62;
    uVar52 = uVar40 + uVar54 * uVar60;
    uVar38 = (uVar41 & 0xffffffff) * uVar55;
    uVar40 = (ulong)CARRY8(uVar40,uVar54 * uVar60);
    uVar37 = (uVar41 & 0xffffffff) * uVar60;
    uVar56 = uVar53 + uVar35;
    uVar59 = uVar59 * uVar62;
    uVar53 = (ulong)CARRY8(uVar53,uVar35);
    uVar35 = uVar56 + uVar61;
    if (CARRY8(uVar56,uVar61)) {
      uVar53 = uVar53 + 1;
    }
    uVar56 = uVar35 + uVar37;
    uVar36 = (uVar41 & 0xffffffff) * (uVar36 | uVar43 & 0xffffffff);
    uVar41 = (uVar41 & 0xffffffff) * (local_50 << 2 & 0xffffffff);
    if (CARRY8(uVar35,uVar37)) {
      uVar53 = uVar53 + 1;
    }
    uVar35 = uVar38 + uVar59;
    uVar37 = uVar60 * uVar62 + uVar54 * uVar55;
    uVar54 = (ulong)CARRY8(uVar60 * uVar62,uVar54 * uVar55);
    uVar43 = uVar37 + uVar36;
    uVar39 = uVar39 + uVar42 >> 0x20 | (ulong)CARRY8(uVar39,uVar42) << 0x20;
    if (CARRY8(uVar37,uVar36)) {
      uVar54 = uVar54 + 1;
    }
    uVar60 = uVar43 + uVar40 + (ulong)CARRY8(uVar52,uVar41);
    uVar42 = uVar56 >> 0x20 | uVar53 << 0x20;
    uVar37 = (ulong)CARRY8(uVar52 + uVar41,uVar39);
    uVar53 = uVar35 << 0x20;
    uVar36 = uVar60 + uVar53;
    uVar53 = uVar54 + uVar55 * uVar62 +
             (ulong)(CARRY8(uVar43,uVar40) || CARRY8(uVar43 + uVar40,(ulong)CARRY8(uVar52,uVar41)))
             + (uVar35 >> 0x20 | (ulong)CARRY8(uVar38,uVar59) << 0x20) +
             (ulong)CARRY8(uVar60,uVar53);
    uVar35 = uVar36 + uVar42;
    if (CARRY8(uVar36,uVar42)) {
      uVar53 = uVar53 + 1;
    }
    bVar34 = CARRY8(uVar52 + uVar41 + uVar39,uVar56 << 0x20);
    uVar52 = uVar35 + uVar37 + (ulong)bVar34;
    if (CARRY8(uVar35,uVar37) || CARRY8(uVar35 + uVar37,(ulong)bVar34)) {
      uVar53 = uVar53 + 1;
    }
    iVar50 = (int)(local_60 >> 0x20);
    iVar57 = (int)(uVar47 >> 0x20);
    uVar48 = (uint)(uVar53 >> 0x20);
    if (uVar53 >> 0x31 == 0) {
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u128 sum1@[???] */
      uVar36 = (uVar52 >> 0x20) * (local_60 & 0xffffffff);
      iVar51 = iVar51 + -1;
      uVar39 = (uVar52 & 0xffffffff) * (local_60 >> 0x20);
      uVar37 = (uVar52 & 0xffffffff) * (local_60 & 0xffffffff);
      uVar35 = uVar36 + uVar39;
      uVar56 = uVar35 << 0x20;
      lVar58 = uVar37 + uVar56;
      lVar46 = (local_50 << 0x31) -
               ((uVar35 >> 0x20 | (ulong)CARRY8(uVar36,uVar39) << 0x20) +
                (uVar52 >> 0x20) * (local_60 >> 0x20) +
                (uVar52 & 0xffffffff) * (uVar45 & 0xffffffff) +
                (uVar53 & 0xffffffff) * (local_60 & 0xffffffff) + (ulong)CARRY8(uVar37,uVar56) +
                ((ulong)((int)uVar52 * iVar57 + (int)local_60 * uVar48 +
                         (int)(uVar52 >> 0x20) * (int)uVar45 + iVar50 * (int)uVar53) << 0x20) +
               (ulong)(lVar58 != 0));
    }
    else {
      uVar36 = uVar52 >> 1;
      uVar41 = uVar36 | uVar53 << 0x3f;
                    /* Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum0@[???] */
      uVar38 = (uVar36 & 0xffffffff) * (local_60 >> 0x20);
      uVar39 = uVar53 >> 1;
      uVar53 = uVar53 >> 1;
      uVar42 = (uVar41 >> 0x20) * (local_60 & 0xffffffff);
      uVar35 = uVar42 + uVar38;
      uVar37 = (uVar36 & 0xffffffff) * (local_60 & 0xffffffff);
      uVar56 = uVar35 << 0x20;
      lVar58 = uVar37 + uVar56;
      lVar46 = (local_50 << 0x30) -
               ((uVar35 >> 0x20 | (ulong)CARRY8(uVar42,uVar38) << 0x20) +
                (uVar41 >> 0x20) * (local_60 >> 0x20) +
                (uVar39 & 0xffffffff) * (local_60 & 0xffffffff) +
                (uVar36 & 0xffffffff) * (uVar45 & 0xffffffff) +
                ((ulong)((int)local_60 * (uVar48 >> 1) + (int)(uVar52 >> 1) * iVar57 +
                         iVar50 * (int)uVar53 + (int)(uVar41 >> 0x20) * (int)uVar45) << 0x20) +
                (ulong)CARRY8(uVar37,uVar56) + (ulong)(lVar58 != 0));
      uVar52 = uVar41;
    }
    if (0x3fff < iVar51) {
      auVar28._8_8_ = 0;
      auVar28._0_8_ = uVar44 | 0x7fff000000000000;
      return (f128)(auVar28 << 0x40);
    }
    uVar45 = -lVar58;
    if (-0x3fff < iVar51) {
                    /* Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u1 round@[???] */
      uVar45 = uVar45 >> 0x3f | lVar46 << 1;
      uVar45 = (ulong)(CARRY8(uVar45,~uVar47) ||
                      CARRY8(uVar45 + ~uVar47,(ulong)(local_60 <= (ulong)(lVar58 * -2))));
      auVar26._8_8_ =
           ((ulong)(iVar51 + 0x3fffU) << 0x30) + (uVar53 & 0xffffffffffff | uVar44) +
           (ulong)CARRY8(uVar52,uVar45);
      auVar26._0_8_ = uVar52 + uVar45;
      return (f128)auVar26;
    }
    if (iVar51 + 0x3fffU == 0) {
                    /* Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u1 round@[???] */
      uVar53 = uVar53 & 0xffffffffffff;
      uVar45 = ~(uVar45 >> 0x3f | lVar46 << 1);
      uVar45 = (ulong)(!CARRY8(uVar47,uVar45) &&
                      !CARRY8(uVar47 + uVar45,(ulong)((ulong)(lVar58 * -2) <= local_60)));
      if (CARRY8(uVar52,uVar45)) {
        uVar53 = uVar53 + 1;
      }
      if (uVar53 >> 0x30 == 0) {
        auVar24._8_8_ = uVar53 | uVar44;
        auVar24._0_8_ = uVar52 + uVar45;
        return (f128)auVar24;
      }
      auVar31._8_8_ = 0;
      auVar31._0_8_ = uVar44 | 0x1000000000000;
      return (f128)(auVar31 << 0x40);
    }
                    /* Unresolved local var: u7 shiftAmount@[???]
                       Unresolved local var: bool shouldRound@[???]
                       Unresolved local var: u128 roundedQuotient@[???]
                       Unresolved local var: u128 denormQuotient@[???]
                       Unresolved local var: u128 absResult@[???] */
    uVar49 = 2 - iVar51;
    uVar48 = uVar49 & 0x7f;
    if (0x70 < uVar48) {
      auVar27._8_8_ = 0;
      auVar27._0_8_ = uVar44;
      return (f128)(auVar27 << 0x40);
    }
    uVar45 = ~(uVar45 >> 0x3f | lVar46 << 1);
    uVar45 = (ulong)(!CARRY8(uVar47,uVar45) &&
                    !CARRY8(uVar47 + uVar45,(ulong)((ulong)(lVar58 * -2) <= local_60)));
    if (CARRY8(uVar52,uVar45)) {
      uVar53 = uVar53 + 1;
    }
    bVar34 = (uVar49 & 0x40) == 0;
    uVar35 = uVar53 >> ((ulong)uVar48 & 0x3f);
    uVar56 = 0;
    if (bVar34) {
      uVar56 = uVar35;
    }
    if (bVar34) {
      uVar35 = (uVar53 << 1) << ((ulong)~uVar49 & 0x3f) | uVar52 + uVar45 >> ((ulong)uVar48 & 0x3f);
    }
    auVar25._8_8_ = uVar56 & 0xffffffffffff | uVar44;
    auVar25._0_8_ = uVar35;
    return (f128)auVar25;
  }
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  uVar56 = uStack_48 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar56 || CARRY8(uVar56 + 0x8000ffffffffffff,(ulong)(local_50 != 0))) {
    auVar22._8_8_ = uStack_48 | 0x800000000000;
    auVar22._0_8_ = local_50;
    return (f128)auVar22;
  }
  uVar35 = uStack_58 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar35 || CARRY8(uVar35 + 0x8000ffffffffffff,(ulong)(local_60 != 0))) {
    auVar23._8_8_ = uStack_58 | 0x800000000000;
    auVar23._0_8_ = local_60;
    return (f128)auVar23;
  }
  if (local_50 == 0 && uVar56 == 0x7fff000000000000) {
    if (local_60 != 0 || uVar35 != 0x7fff000000000000) {
      auVar30._8_8_ = 0;
      auVar30._0_8_ = uVar44 | 0x7fff000000000000;
      return (f128)(auVar30 << 0x40);
    }
  }
  else {
    if (local_60 == 0 && uVar35 == 0x7fff000000000000) {
      auVar29._8_8_ = 0;
      auVar29._0_8_ = uVar44;
      return (f128)(auVar29 << 0x40);
    }
    if (local_50 != 0 || uVar56 != 0) {
      if (local_60 == 0 && uVar35 == 0) {
        auVar33._8_8_ = 0;
        auVar33._0_8_ = uVar44 | 0x7fff000000000000;
        return (f128)(auVar33 << 0x40);
      }
      if (uVar56 >> 0x30 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
        iVar51 = (int)LZCOUNT(uVar52);
        if (uVar52 == 0) {
          iVar51 = (int)LZCOUNT(local_50) + 0x40;
        }
        uVar36 = local_50 >> 1;
        uVar1 = iVar51 - 0xf;
        uVar56 = local_50 << ((ulong)uVar1 & 0x3f);
        uVar53 = uVar52 << ((ulong)uVar1 & 0x3f);
        bVar34 = (uVar1 & 0x40) == 0;
        local_50 = 0;
        if (bVar34) {
          local_50 = uVar56;
        }
        iVar51 = 1 - (uVar1 & 0xff);
        uVar52 = uVar56;
        if (bVar34) {
          uVar52 = uVar53 | uVar36 >> ((ulong)~uVar1 & 0x3f);
        }
      }
      else {
        iVar51 = 0;
      }
      if (uVar35 >> 0x30 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
        iVar50 = (int)LZCOUNT(uVar45);
        if (uVar45 == 0) {
          iVar50 = (int)LZCOUNT(local_60) + 0x40;
        }
        uVar53 = local_60 >> 1;
        uVar1 = iVar50 - 0xf;
        uVar56 = local_60 << ((ulong)uVar1 & 0x3f);
        uVar35 = uVar45 << ((ulong)uVar1 & 0x3f);
        bVar34 = (uVar1 & 0x40) == 0;
        local_60 = 0;
        if (bVar34) {
          local_60 = uVar56;
        }
        uVar45 = uVar56;
        if (bVar34) {
          uVar45 = uVar35 | uVar53 >> ((ulong)~uVar1 & 0x3f);
        }
        iVar51 = iVar51 + (uVar1 & 0xff) + -1;
      }
      goto LAB_010f540c;
    }
    if (local_60 != 0 || uVar35 != 0) {
      auVar32._8_8_ = 0;
      auVar32._0_8_ = uVar44;
      return (f128)(auVar32 << 0x40);
    }
  }
  return (f128)(ZEXT816(0x7fff800000000000) << 0x40);
}

