
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __cdecl
std::__1::to_wstring
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
           *__return_storage_ptr__,long param_1)

{
  ulonglong uVar1;
  int iVar2;
  char *pcVar3;
  ulonglong uVar4;
  short *psVar5;
  short *psVar6;
  char *pcVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined1 uVar18;
  undefined1 auVar16 [16];
  undefined1 auVar15 [16];
  undefined1 auVar14 [16];
  undefined1 auVar13 [16];
  undefined1 auVar12 [16];
  undefined1 auVar11 [16];
  undefined1 auVar17 [16];
  undefined1 auVar26 [16];
  undefined1 auVar25 [16];
  undefined1 auVar24 [16];
  undefined1 auVar23 [16];
  undefined1 auVar22 [16];
  undefined1 auVar21 [16];
  undefined1 auVar20 [16];
  undefined1 auVar19 [16];
  undefined1 auVar27 [16];
  undefined8 local_3b;
  undefined1 auStack_33 [3];
  
  pcVar3 = auStack_33 + 3;
  if (param_1 < 0) {
    pcVar7 = (char *)((longlong)&local_3b + 1);
    local_3b._0_1_ = '-';
    param_1 = -param_1;
  }
  else {
    pcVar7 = (char *)&local_3b;
  }
  if ((longlong)(auStack_33 + (3 - (longlong)pcVar7)) < 10) {
    iVar2 = 0x1f;
    if ((param_1 | 1U) != 0) {
      for (; (param_1 | 1U) >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    uVar9 = iVar2 * 0x4d1 + 0x4d1U >> 0xc;
    if ((longlong)(ulonglong)((uVar9 - ((uint)param_1 < __itoa::__pow10_32[uVar9])) + 1) <=
        (longlong)(auStack_33 + (3 - (longlong)pcVar7))) goto LAB_14000cb9d;
  }
  else {
LAB_14000cb9d:
    pcVar3 = __itoa::__base_10_u32(pcVar7,param_1);
  }
  pcVar7 = (char *)&local_3b;
  uVar4 = (longlong)pcVar3 - (longlong)pcVar7;
  if (0x7ffffffffffffff5 < uVar4) {
                    /* WARNING: Subroutine does not return */
    basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
    __throw_length_error();
  }
  if (uVar4 < 0xb) {
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)uVar4 * '\x02');
    psVar5 = (short *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 2);
  }
  else {
    uVar10 = (uVar4 & 0x7ffffffffffffffc) + 4;
    uVar8 = 0xe;
    if (uVar10 != 0xc) {
      uVar8 = uVar10;
    }
    psVar5 = operator_new(uVar8 * 2);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar8 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar4;
    *(short **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = psVar5;
  }
  if (pcVar7 != pcVar3) {
    uVar4 = (longlong)pcVar3 - (longlong)pcVar7;
    if (uVar4 < 0x10) {
      psVar6 = psVar5;
    }
    else {
      uVar8 = uVar4 & 0xfffffffffffffff0;
      psVar6 = psVar5 + uVar8;
      pcVar7 = auStack_33 + (uVar8 - 8);
      uVar10 = 0;
      do {
        uVar1 = *(ulonglong *)(auStack_33 + (uVar10 - 8));
        uVar18 = (undefined1)(uVar1 >> 0x38);
        auVar16._8_6_ = 0;
        auVar16._0_8_ = uVar1;
        auVar16[0xe] = uVar18;
        auVar16[0xf] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x30);
        auVar15._14_2_ = auVar16._14_2_;
        auVar15._8_5_ = 0;
        auVar15._0_8_ = uVar1;
        auVar15[0xd] = uVar18;
        auVar14._13_3_ = auVar15._13_3_;
        auVar14._8_4_ = 0;
        auVar14._0_8_ = uVar1;
        auVar14[0xc] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x28);
        auVar13._12_4_ = auVar14._12_4_;
        auVar13._8_3_ = 0;
        auVar13._0_8_ = uVar1;
        auVar13[0xb] = uVar18;
        auVar12._11_5_ = auVar13._11_5_;
        auVar12._8_2_ = 0;
        auVar12._0_8_ = uVar1;
        auVar12[10] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x20);
        auVar27._10_6_ = auVar12._10_6_;
        auVar27[8] = 0;
        auVar27._0_8_ = uVar1;
        auVar27[9] = uVar18;
        auVar17._9_7_ = auVar27._9_7_;
        auVar17[8] = uVar18;
        auVar17._0_8_ = uVar1;
        uVar18 = (undefined1)(uVar1 >> 0x18);
        auVar11._8_8_ = auVar17._8_8_;
        auVar11[7] = uVar18;
        auVar11[6] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x10);
        auVar11[5] = uVar18;
        auVar11[4] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 8);
        auVar11[3] = uVar18;
        auVar11[2] = uVar18;
        auVar11[0] = (undefined1)uVar1;
        auVar11[1] = auVar11[0];
        uVar1 = *(ulonglong *)(auStack_33 + uVar10);
        uVar18 = (undefined1)(uVar1 >> 0x38);
        auVar26._8_6_ = 0;
        auVar26._0_8_ = uVar1;
        auVar26[0xe] = uVar18;
        auVar26[0xf] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x30);
        auVar25._14_2_ = auVar26._14_2_;
        auVar25._8_5_ = 0;
        auVar25._0_8_ = uVar1;
        auVar25[0xd] = uVar18;
        auVar24._13_3_ = auVar25._13_3_;
        auVar24._8_4_ = 0;
        auVar24._0_8_ = uVar1;
        auVar24[0xc] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x28);
        auVar23._12_4_ = auVar24._12_4_;
        auVar23._8_3_ = 0;
        auVar23._0_8_ = uVar1;
        auVar23[0xb] = uVar18;
        auVar22._11_5_ = auVar23._11_5_;
        auVar22._8_2_ = 0;
        auVar22._0_8_ = uVar1;
        auVar22[10] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x20);
        auVar21._10_6_ = auVar22._10_6_;
        auVar21[8] = 0;
        auVar21._0_8_ = uVar1;
        auVar21[9] = uVar18;
        auVar20._9_7_ = auVar21._9_7_;
        auVar20[8] = uVar18;
        auVar20._0_8_ = uVar1;
        uVar18 = (undefined1)(uVar1 >> 0x18);
        auVar19._8_8_ = auVar20._8_8_;
        auVar19[7] = uVar18;
        auVar19[6] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 0x10);
        auVar19[5] = uVar18;
        auVar19[4] = uVar18;
        uVar18 = (undefined1)(uVar1 >> 8);
        auVar19[3] = uVar18;
        auVar19[2] = uVar18;
        auVar19[0] = (undefined1)uVar1;
        auVar19[1] = auVar19[0];
        auVar17 = psraw(auVar11,8);
        auVar27 = psraw(auVar19,8);
        *(undefined1 (*) [16])(psVar5 + uVar10) = auVar17;
        *(undefined1 (*) [16])(psVar5 + uVar10 + 8) = auVar27;
        uVar10 = uVar10 + 0x10;
      } while (uVar8 != uVar10);
      psVar5 = psVar6;
      if (uVar4 == uVar8) goto LAB_14000cc93;
    }
    do {
      *psVar6 = (short)*pcVar7;
      psVar6 = psVar6 + 1;
      pcVar7 = pcVar7 + 1;
      psVar5 = psVar6;
    } while (pcVar7 != pcVar3);
  }
LAB_14000cc93:
  *psVar5 = 0;
  return __return_storage_ptr__;
}

