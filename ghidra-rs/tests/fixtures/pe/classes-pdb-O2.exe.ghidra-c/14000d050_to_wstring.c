
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __cdecl
std::__1::to_wstring
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
           *__return_storage_ptr__,ulong param_1)

{
  ulonglong uVar1;
  ulonglong *puVar2;
  short *psVar3;
  short *psVar4;
  ulonglong uVar5;
  ulonglong *puVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined1 uVar16;
  undefined1 auVar14 [16];
  undefined1 auVar13 [16];
  undefined1 auVar12 [16];
  undefined1 auVar11 [16];
  undefined1 auVar10 [16];
  undefined1 auVar9 [16];
  undefined1 auVar15 [16];
  undefined1 auVar24 [16];
  undefined1 auVar23 [16];
  undefined1 auVar22 [16];
  undefined1 auVar21 [16];
  undefined1 auVar20 [16];
  undefined1 auVar19 [16];
  undefined1 auVar18 [16];
  undefined1 auVar17 [16];
  undefined1 auVar25 [16];
  ulonglong local_43;
  undefined1 auStack_3b [3];
  
  puVar6 = &local_43;
  puVar2 = (ulonglong *)__itoa::__base_10_u32((char *)puVar6,param_1);
  uVar8 = (longlong)puVar2 - (longlong)puVar6;
  if (0x7ffffffffffffff5 < uVar8) {
                    /* WARNING: Subroutine does not return */
    basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
    __throw_length_error();
  }
  if (uVar8 < 0xb) {
    (__return_storage_ptr__->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)uVar8 * '\x02');
    psVar3 = (short *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 2);
  }
  else {
    uVar7 = (uVar8 & 0x7ffffffffffffffc) + 4;
    uVar5 = 0xe;
    if (uVar7 != 0xc) {
      uVar5 = uVar7;
    }
    psVar3 = operator_new(uVar5 * 2);
    *(ulonglong *)&(__return_storage_ptr__->field0_0x0).__rep_ = uVar5 | 1;
    *(ulonglong *)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 8) = uVar8;
    *(short **)((longlong)&(__return_storage_ptr__->field0_0x0).__rep_ + 0x10) = psVar3;
  }
  if (puVar6 != puVar2) {
    if (uVar8 < 0x10) {
      psVar4 = psVar3;
    }
    else {
      uVar7 = uVar8 & 0x7ffffffffffffff0;
      psVar4 = psVar3 + uVar7;
      puVar6 = (ulonglong *)(auStack_3b + (uVar7 - 8));
      uVar5 = 0;
      do {
        uVar1 = *(ulonglong *)(auStack_3b + (uVar5 - 8));
        uVar16 = (undefined1)(uVar1 >> 0x38);
        auVar14._8_6_ = 0;
        auVar14._0_8_ = uVar1;
        auVar14[0xe] = uVar16;
        auVar14[0xf] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x30);
        auVar13._14_2_ = auVar14._14_2_;
        auVar13._8_5_ = 0;
        auVar13._0_8_ = uVar1;
        auVar13[0xd] = uVar16;
        auVar12._13_3_ = auVar13._13_3_;
        auVar12._8_4_ = 0;
        auVar12._0_8_ = uVar1;
        auVar12[0xc] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x28);
        auVar11._12_4_ = auVar12._12_4_;
        auVar11._8_3_ = 0;
        auVar11._0_8_ = uVar1;
        auVar11[0xb] = uVar16;
        auVar10._11_5_ = auVar11._11_5_;
        auVar10._8_2_ = 0;
        auVar10._0_8_ = uVar1;
        auVar10[10] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x20);
        auVar25._10_6_ = auVar10._10_6_;
        auVar25[8] = 0;
        auVar25._0_8_ = uVar1;
        auVar25[9] = uVar16;
        auVar15._9_7_ = auVar25._9_7_;
        auVar15[8] = uVar16;
        auVar15._0_8_ = uVar1;
        uVar16 = (undefined1)(uVar1 >> 0x18);
        auVar9._8_8_ = auVar15._8_8_;
        auVar9[7] = uVar16;
        auVar9[6] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x10);
        auVar9[5] = uVar16;
        auVar9[4] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 8);
        auVar9[3] = uVar16;
        auVar9[2] = uVar16;
        auVar9[0] = (undefined1)uVar1;
        auVar9[1] = auVar9[0];
        uVar1 = *(ulonglong *)(auStack_3b + uVar5);
        uVar16 = (undefined1)(uVar1 >> 0x38);
        auVar24._8_6_ = 0;
        auVar24._0_8_ = uVar1;
        auVar24[0xe] = uVar16;
        auVar24[0xf] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x30);
        auVar23._14_2_ = auVar24._14_2_;
        auVar23._8_5_ = 0;
        auVar23._0_8_ = uVar1;
        auVar23[0xd] = uVar16;
        auVar22._13_3_ = auVar23._13_3_;
        auVar22._8_4_ = 0;
        auVar22._0_8_ = uVar1;
        auVar22[0xc] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x28);
        auVar21._12_4_ = auVar22._12_4_;
        auVar21._8_3_ = 0;
        auVar21._0_8_ = uVar1;
        auVar21[0xb] = uVar16;
        auVar20._11_5_ = auVar21._11_5_;
        auVar20._8_2_ = 0;
        auVar20._0_8_ = uVar1;
        auVar20[10] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x20);
        auVar19._10_6_ = auVar20._10_6_;
        auVar19[8] = 0;
        auVar19._0_8_ = uVar1;
        auVar19[9] = uVar16;
        auVar18._9_7_ = auVar19._9_7_;
        auVar18[8] = uVar16;
        auVar18._0_8_ = uVar1;
        uVar16 = (undefined1)(uVar1 >> 0x18);
        auVar17._8_8_ = auVar18._8_8_;
        auVar17[7] = uVar16;
        auVar17[6] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 0x10);
        auVar17[5] = uVar16;
        auVar17[4] = uVar16;
        uVar16 = (undefined1)(uVar1 >> 8);
        auVar17[3] = uVar16;
        auVar17[2] = uVar16;
        auVar17[0] = (undefined1)uVar1;
        auVar17[1] = auVar17[0];
        auVar15 = psraw(auVar9,8);
        auVar25 = psraw(auVar17,8);
        *(undefined1 (*) [16])(psVar3 + uVar5) = auVar15;
        *(undefined1 (*) [16])(psVar3 + uVar5 + 8) = auVar25;
        uVar5 = uVar5 + 0x10;
      } while (uVar7 != uVar5);
      psVar3 = psVar4;
      if (uVar8 == uVar7) goto LAB_14000d163;
    }
    do {
      *psVar4 = (short)(char)*puVar6;
      psVar4 = psVar4 + 1;
      puVar6 = (ulonglong *)((longlong)puVar6 + 1);
      psVar3 = psVar4;
    } while (puVar6 != puVar2);
  }
LAB_14000d163:
  *psVar3 = 0;
  return __return_storage_ptr__;
}

