
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __cdecl
std::__1::to_wstring
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
           *__return_storage_ptr__,long64 param_1)

{
  char *pcVar1;
  ulonglong uVar2;
  short *psVar3;
  short *psVar4;
  ulonglong uVar5;
  char *pcVar6;
  uint uVar7;
  longlong lVar8;
  int iVar9;
  ulonglong uVar10;
  longlong lVar11;
  undefined1 uVar19;
  undefined1 auVar17 [16];
  undefined1 auVar16 [16];
  undefined1 auVar15 [16];
  undefined1 auVar14 [16];
  undefined1 auVar13 [16];
  undefined1 auVar12 [16];
  undefined1 auVar18 [16];
  undefined1 auVar27 [16];
  undefined1 auVar26 [16];
  undefined1 auVar25 [16];
  undefined1 auVar24 [16];
  undefined1 auVar23 [16];
  undefined1 auVar22 [16];
  undefined1 auVar21 [16];
  undefined1 auVar20 [16];
  undefined1 auVar28 [16];
  undefined8 local_48;
  ulonglong uStack_40;
  char acStack_34 [4];
  
  pcVar1 = acStack_34;
  if (param_1 < 0) {
    pcVar6 = (char *)((longlong)&local_48 + 1);
    local_48._0_1_ = '-';
    param_1 = -param_1;
  }
  else {
    pcVar6 = (char *)&local_48;
  }
  if ((longlong)pcVar1 - (longlong)pcVar6 < 0x14) {
    lVar8 = 0x3f;
    if ((param_1 | 1U) != 0) {
      for (; (param_1 | 1U) >> lVar8 == 0; lVar8 = lVar8 + -1) {
      }
    }
    uVar7 = (int)lVar8 * 0x4d1 + 0x4d1U >> 0xc;
    if ((longlong)(ulonglong)((uVar7 - ((ulonglong)param_1 < __itoa::__pow10_64[uVar7])) + 1) <=
        (longlong)pcVar1 - (longlong)pcVar6) goto LAB_14000cd23;
  }
  else {
LAB_14000cd23:
    if ((ulonglong)param_1 >> 0x20 == 0) {
      pcVar1 = __itoa::__base_10_u32(pcVar6,(uint)param_1);
    }
    else {
      if (0x9502f8 < (ulonglong)param_1 >> 10) {
        pcVar6 = __itoa::__base_10_u32(pcVar6,(uint)((ulonglong)param_1 / 10000000000));
        param_1 = (ulonglong)param_1 % 10000000000;
      }
      *(undefined2 *)pcVar6 =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + ((ulonglong)param_1 / 100000000) * 2);
      uVar10 = (ulonglong)param_1 % 100000000;
      *(undefined2 *)(pcVar6 + 2) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (uVar10 / 1000000) * 2);
      uVar7 = (int)uVar10 + (int)(uVar10 / 1000000) * -1000000;
      uVar10 = (ulonglong)uVar7 * 0x68db9;
      *(undefined2 *)(pcVar6 + 4) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (uVar10 >> 0x20) * 2);
      iVar9 = uVar7 + (int)(uVar10 >> 0x20) * -10000;
      uVar7 = (uint)(iVar9 * 0x147b) >> 0x13;
      *(undefined2 *)(pcVar6 + 6) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (ulonglong)uVar7 * 2);
      *(undefined2 *)(pcVar6 + 8) =
           *(undefined2 *)
            (
            "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899"
            + (ulonglong)(iVar9 + uVar7 * -100 & 0xffff) * 2);
      pcVar1 = pcVar6 + 10;
    }
  }
  pcVar6 = (char *)&local_48;
  uVar10 = (longlong)pcVar1 - (longlong)pcVar6;
  if (0x7ffffffffffffff5 < uVar10) {
                    /* WARNING: Subroutine does not return */
    basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
    __throw_length_error();
  }
  if (uVar10 < 0xb) {
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)uVar10 * '\x02');
    psVar3 = (short *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 2);
  }
  else {
    uVar2 = (uVar10 & 0x7ffffffffffffffc) + 4;
    uVar5 = 0xe;
    if (uVar2 != 0xc) {
      uVar5 = uVar2;
    }
    psVar3 = operator_new(uVar5 * 2);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar5 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar10;
    *(short **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = psVar3;
  }
  if (pcVar6 != pcVar1) {
    if (uVar10 < 0x10) {
      psVar4 = psVar3;
    }
    else {
      uVar5 = (ulonglong)((uint)pcVar1 & 0xf);
      lVar11 = uVar10 - uVar5;
      psVar4 = psVar3 + lVar11;
      pcVar6 = acStack_34 + lVar11 + -0x14;
      lVar8 = 0;
      do {
        uVar10 = *(ulonglong *)(acStack_34 + lVar8 + -0x14);
        uVar19 = (undefined1)(uVar10 >> 0x38);
        auVar17._8_6_ = 0;
        auVar17._0_8_ = uVar10;
        auVar17[0xe] = uVar19;
        auVar17[0xf] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x30);
        auVar16._14_2_ = auVar17._14_2_;
        auVar16._8_5_ = 0;
        auVar16._0_8_ = uVar10;
        auVar16[0xd] = uVar19;
        auVar15._13_3_ = auVar16._13_3_;
        auVar15._8_4_ = 0;
        auVar15._0_8_ = uVar10;
        auVar15[0xc] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x28);
        auVar14._12_4_ = auVar15._12_4_;
        auVar14._8_3_ = 0;
        auVar14._0_8_ = uVar10;
        auVar14[0xb] = uVar19;
        auVar13._11_5_ = auVar14._11_5_;
        auVar13._8_2_ = 0;
        auVar13._0_8_ = uVar10;
        auVar13[10] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x20);
        auVar28._10_6_ = auVar13._10_6_;
        auVar28[8] = 0;
        auVar28._0_8_ = uVar10;
        auVar28[9] = uVar19;
        auVar18._9_7_ = auVar28._9_7_;
        auVar18[8] = uVar19;
        auVar18._0_8_ = uVar10;
        uVar19 = (undefined1)(uVar10 >> 0x18);
        auVar12._8_8_ = auVar18._8_8_;
        auVar12[7] = uVar19;
        auVar12[6] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x10);
        auVar12[5] = uVar19;
        auVar12[4] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 8);
        auVar12[3] = uVar19;
        auVar12[2] = uVar19;
        auVar12[0] = (undefined1)uVar10;
        auVar12[1] = auVar12[0];
        uVar10 = *(ulonglong *)(acStack_34 + lVar8 + -0xc);
        uVar19 = (undefined1)(uVar10 >> 0x38);
        auVar27._8_6_ = 0;
        auVar27._0_8_ = uVar10;
        auVar27[0xe] = uVar19;
        auVar27[0xf] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x30);
        auVar26._14_2_ = auVar27._14_2_;
        auVar26._8_5_ = 0;
        auVar26._0_8_ = uVar10;
        auVar26[0xd] = uVar19;
        auVar25._13_3_ = auVar26._13_3_;
        auVar25._8_4_ = 0;
        auVar25._0_8_ = uVar10;
        auVar25[0xc] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x28);
        auVar24._12_4_ = auVar25._12_4_;
        auVar24._8_3_ = 0;
        auVar24._0_8_ = uVar10;
        auVar24[0xb] = uVar19;
        auVar23._11_5_ = auVar24._11_5_;
        auVar23._8_2_ = 0;
        auVar23._0_8_ = uVar10;
        auVar23[10] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x20);
        auVar22._10_6_ = auVar23._10_6_;
        auVar22[8] = 0;
        auVar22._0_8_ = uVar10;
        auVar22[9] = uVar19;
        auVar21._9_7_ = auVar22._9_7_;
        auVar21[8] = uVar19;
        auVar21._0_8_ = uVar10;
        uVar19 = (undefined1)(uVar10 >> 0x18);
        auVar20._8_8_ = auVar21._8_8_;
        auVar20[7] = uVar19;
        auVar20[6] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 0x10);
        auVar20[5] = uVar19;
        auVar20[4] = uVar19;
        uVar19 = (undefined1)(uVar10 >> 8);
        auVar20[3] = uVar19;
        auVar20[2] = uVar19;
        auVar20[0] = (undefined1)uVar10;
        auVar20[1] = auVar20[0];
        auVar18 = psraw(auVar12,8);
        auVar28 = psraw(auVar20,8);
        *(undefined1 (*) [16])(psVar3 + lVar8) = auVar18;
        *(undefined1 (*) [16])(psVar3 + lVar8 + 8) = auVar28;
        lVar8 = lVar8 + 0x10;
      } while (lVar11 != lVar8);
      psVar3 = psVar4;
      if (uVar5 == 0) goto LAB_14000cf03;
    }
    do {
      *psVar4 = (short)*pcVar6;
      psVar4 = psVar4 + 1;
      pcVar6 = pcVar6 + 1;
      psVar3 = psVar4;
    } while (pcVar6 != pcVar1);
  }
LAB_14000cf03:
  *psVar3 = 0;
  return __return_storage_ptr__;
}

