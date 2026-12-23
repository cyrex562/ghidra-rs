
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::insert
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,ulong64 param_2,wchar_t param_3)

{
  uchar *puVar1;
  byte bVar2;
  ulong64 uVar3;
  ulonglong uVar4;
  ulong64 uVar5;
  longlong lVar6;
  ulonglong uVar7;
  longlong lVar8;
  undefined6 in_register_0000008a;
  ulonglong uVar9;
  longlong lVar10;
  uint uVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  
  bVar2 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar7 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar7 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar7 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if (param_2 == 0) {
    return this;
  }
  uVar5 = 10;
  if ((bVar2 & 1) != 0) {
    uVar5 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if (uVar5 - uVar7 < param_2) {
    __grow_by(this,uVar5,(uVar7 + param_2) - uVar5,uVar7,param_1,0,param_2);
    *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar7 + param_2;
    lVar10 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  else {
    if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
      lVar10 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar10 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    if (uVar7 - param_1 != 0) {
      puVar1 = (uchar *)(lVar10 + param_1 * 2);
      memmoveFast(puVar1 + param_2 * 2,puVar1,(uVar7 - param_1) * 2);
    }
  }
  lVar8 = lVar10 + param_1 * 2;
  if (param_2 < 4) {
    lVar6 = lVar8;
    uVar5 = param_2;
  }
  else {
    uVar11 = (uint)CONCAT62(in_register_0000008a,param_3);
    if (param_2 < 0x10) {
      uVar4 = 0;
    }
    else {
      uVar4 = param_2 & 0xfffffffffffffff0;
      auVar13 = pshuflw(ZEXT416(uVar11),ZEXT416(uVar11),0);
      auVar12._0_8_ = auVar13._0_8_;
      auVar12._8_4_ = auVar13._0_4_;
      auVar12._12_4_ = auVar13._4_4_;
      uVar9 = 0;
      do {
        *(undefined1 (*) [16])(lVar10 + uVar9 * 2 + param_1 * 2) = auVar12;
        *(undefined1 (*) [16])(lVar10 + uVar9 * 2 + param_1 * 2 + 0x10) = auVar12;
        uVar9 = uVar9 + 0x10;
      } while (uVar4 != uVar9);
      if (param_2 == uVar4) goto LAB_140009c1e;
      if ((param_2 & 0xc) == 0) {
        lVar6 = lVar8 + uVar4 * 2;
        uVar5 = (ulong64)((uint)param_2 & 0xf);
        goto LAB_140009c03;
      }
    }
    uVar9 = param_2 & 0xfffffffffffffffc;
    lVar6 = lVar8 + uVar9 * 2;
    uVar5 = (ulong64)((uint)param_2 & 3);
    auVar13 = pshuflw(ZEXT416(uVar11),ZEXT416(uVar11),0);
    do {
      *(longlong *)(lVar8 + uVar4 * 2) = auVar13._0_8_;
      uVar4 = uVar4 + 4;
    } while (uVar9 != uVar4);
    if (param_2 == uVar9) goto LAB_140009c1e;
  }
LAB_140009c03:
  uVar3 = 0;
  do {
    *(wchar_t *)(lVar6 + uVar3 * 2) = param_3;
    uVar3 = uVar3 + 1;
  } while (uVar5 != uVar3);
LAB_140009c1e:
  lVar8 = uVar7 + param_2;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)lVar8 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar8;
  }
  *(undefined2 *)(lVar10 + lVar8 * 2) = 0;
  return this;
}

