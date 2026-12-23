
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::append
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,wchar_t param_2)

{
  __compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
  _Var1;
  longlong lVar2;
  ulonglong uVar3;
  ulong64 uVar4;
  longlong lVar5;
  ulong64 uVar6;
  uint uVar7;
  undefined6 in_register_00000082;
  ulong64 uVar8;
  ulonglong uVar9;
  longlong lVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  if (param_1 == 0) {
    return this;
  }
  uVar3 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar6 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar6 = (uVar3 & 0xfffffffffffffffe) - 1;
  }
  _Var1 = SUB81(uVar3,0);
  if ((uVar3 & 1) == 0) {
    uVar4 = (ulong64)((uint)uVar3 >> 1 & 0x7f);
  }
  else {
    uVar4 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar6 - uVar4 < param_1) {
    __grow_by(this,uVar6,(param_1 - uVar6) + uVar4,uVar4,uVar4,0,0);
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar4;
    _Var1 = (this->field0_0x0).__padding1_917_;
  }
  uVar7 = (uint)CONCAT62(in_register_00000082,param_2);
  if (((byte)_Var1 & 1) == 0) {
    lVar2 = (longlong)&(this->field0_0x0).__rep_ + 2;
  }
  else {
    lVar2 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  lVar5 = lVar2 + uVar4 * 2;
  if (param_1 < 4) {
    uVar6 = param_1;
    lVar10 = lVar5;
  }
  else {
    if (param_1 < 0x10) {
      uVar9 = 0;
    }
    else {
      uVar9 = param_1 & 0xfffffffffffffff0;
      auVar12 = pshuflw(ZEXT416(uVar7),ZEXT416(uVar7),0);
      auVar11._0_8_ = auVar12._0_8_;
      auVar11._8_4_ = auVar12._0_4_;
      auVar11._12_4_ = auVar12._4_4_;
      uVar3 = 0;
      do {
        *(undefined1 (*) [16])(lVar2 + uVar3 * 2 + uVar4 * 2) = auVar11;
        *(undefined1 (*) [16])(lVar2 + uVar3 * 2 + uVar4 * 2 + 0x10) = auVar11;
        uVar3 = uVar3 + 0x10;
      } while (uVar9 != uVar3);
      if (param_1 == uVar9) goto LAB_14000944e;
      if ((param_1 & 0xc) == 0) {
        lVar10 = lVar5 + uVar9 * 2;
        uVar6 = (ulong64)((uint)param_1 & 0xf);
        goto LAB_140009434;
      }
    }
    uVar3 = param_1 & 0xfffffffffffffffc;
    lVar10 = lVar5 + uVar3 * 2;
    uVar6 = (ulong64)((uint)param_1 & 3);
    auVar12 = pshuflw(ZEXT416(uVar7),ZEXT416(uVar7),0);
    do {
      *(longlong *)(lVar5 + uVar9 * 2) = auVar12._0_8_;
      uVar9 = uVar9 + 4;
    } while (uVar3 != uVar9);
    if (param_1 == uVar3) goto LAB_14000944e;
  }
LAB_140009434:
  uVar8 = 0;
  do {
    *(wchar_t *)(lVar10 + uVar8 * 2) = param_2;
    uVar8 = uVar8 + 1;
  } while (uVar6 != uVar8);
LAB_14000944e:
  lVar5 = uVar4 + param_1;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )((char)lVar5 * '\x02');
  }
  else {
    *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar5;
  }
  *(undefined2 *)(lVar2 + lVar5 * 2) = 0;
  return this;
}

