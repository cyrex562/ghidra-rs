
ulong128 * __cdecl
__muloti4(ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,int *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  bool bVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  longlong lVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  longlong lVar16;
  
  uVar14 = (ulonglong)*__return_storage_ptr__;
  uVar1 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar2 = (ulonglong)*param_1;
  uVar3 = *(ulonglong *)((longlong)param_1 + 8);
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar14;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar2;
  auVar11._8_8_ = ((longlong)uVar1 >> 0x3f) * uVar2;
  auVar11._0_8_ = SUB168(auVar4 * auVar7,8);
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar1;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar2;
  auVar11 = auVar5 * auVar8 + auVar11;
  uVar15 = auVar11._8_8_;
  *(undefined4 *)param_2 = 0;
  auVar12._8_8_ = ((longlong)uVar3 >> 0x3f) * uVar14;
  auVar12._0_8_ = auVar11._0_8_;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar14;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar3;
  auVar12 = auVar6 * auVar9 + auVar12;
  uVar14 = auVar12._8_8_;
  lVar13 = uVar1 * uVar3 + uVar14 + uVar15;
  lVar16 = auVar12._0_8_ >> 0x3f;
  bVar10 = SUB168(SEXT816((longlong)uVar1) * SEXT816((longlong)uVar3),8) +
           ((longlong)uVar14 >> 0x3f) + ((longlong)uVar15 >> 0x3f) +
           (ulonglong)CARRY8(uVar14,uVar15) + (ulonglong)CARRY8(uVar1 * uVar3,uVar14 + uVar15) !=
           lVar16;
  if (((longlong)uVar1 < 0 && (uVar3 == 0x8000000000000000 && uVar2 == 0)) ||
     (lVar16 != lVar13 || bVar10)) {
    *(undefined4 *)param_2 = 1;
  }
  return (ulong128 *)CONCAT71((int7)((ulonglong)lVar13 >> 8),lVar16 != lVar13 || bVar10);
}

