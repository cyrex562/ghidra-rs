
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::assign
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,wchar_t param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  longlong lVar4;
  uint uVar5;
  undefined6 in_register_00000082;
  ulong64 uVar6;
  ulonglong uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  
  uVar2 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar7 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar7 = (uVar2 & 0xfffffffffffffffe) - 1;
  }
  if (param_1 < uVar7 || param_1 - uVar7 == 0) {
    if ((uVar2 & 1) == 0) {
      lVar1 = (longlong)&(this->field0_0x0).__rep_ + 2;
      if (param_1 == 0) goto LAB_140009163;
      goto LAB_1400091bf;
    }
    lVar1 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    if (param_1 != 0) goto LAB_1400091bf;
LAB_140009163:
    if ((uVar2 & 1) == 0) goto LAB_14000916d;
  }
  else {
    if ((uVar2 & 1) == 0) {
      uVar6 = (ulong64)((uint)(uVar2 >> 1) & 0x7f);
    }
    else {
      uVar6 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    __grow_by(this,uVar7,param_1 - uVar7,uVar6,0,uVar6,0);
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = 0;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      lVar1 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar1 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
LAB_1400091bf:
    lVar4 = lVar1;
    uVar6 = param_1;
    if (param_1 < 4) {
LAB_140009243:
      uVar3 = 0;
      do {
        *(wchar_t *)(lVar4 + uVar3 * 2) = param_2;
        uVar3 = uVar3 + 1;
      } while (uVar6 != uVar3);
    }
    else {
      uVar5 = (uint)CONCAT62(in_register_00000082,param_2);
      if (param_1 < 0x10) {
        uVar2 = 0;
LAB_14000920f:
        uVar7 = param_1 & 0xfffffffffffffffc;
        lVar4 = lVar1 + uVar7 * 2;
        uVar6 = (ulong64)((uint)param_1 & 3);
        auVar9 = pshuflw(ZEXT416(uVar5),ZEXT416(uVar5),0);
        do {
          *(longlong *)(lVar1 + uVar2 * 2) = auVar9._0_8_;
          uVar2 = uVar2 + 4;
        } while (uVar7 != uVar2);
        if (param_1 != uVar7) goto LAB_140009243;
      }
      else {
        uVar2 = param_1 & 0xfffffffffffffff0;
        auVar9 = pshuflw(ZEXT416(uVar5),ZEXT416(uVar5),0);
        auVar8._0_8_ = auVar9._0_8_;
        auVar8._8_4_ = auVar9._0_4_;
        auVar8._12_4_ = auVar9._4_4_;
        uVar7 = 0;
        do {
          *(undefined1 (*) [16])(lVar1 + uVar7 * 2) = auVar8;
          *(undefined1 (*) [16])(lVar1 + uVar7 * 2 + 0x10) = auVar8;
          uVar7 = uVar7 + 0x10;
        } while (uVar2 != uVar7);
        if (param_1 != uVar2) {
          if ((param_1 & 0xc) == 0) {
            lVar4 = lVar1 + uVar2 * 2;
            uVar6 = (ulong64)((uint)param_1 & 0xf);
            goto LAB_140009243;
          }
          goto LAB_14000920f;
        }
      }
    }
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
LAB_14000916d:
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)param_1 * '\x02');
      goto LAB_14000926f;
    }
  }
  *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_1;
LAB_14000926f:
  *(undefined2 *)(lVar1 + param_1 * 2) = 0;
  return this;
}

