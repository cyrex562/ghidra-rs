
int __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::compare
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_3,
          ulong64 param_4,ulong64 param_5)

{
  byte bVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  bool bVar7;
  
  bVar7 = ((byte)(param_3->field0_0x0).__padding1_917_ & 1) != 0;
  lVar3 = (longlong)&(param_3->field0_0x0).__rep_ + 1;
  if (bVar7) {
    lVar3 = *(longlong *)((longlong)&(param_3->field0_0x0).__rep_ + 0x10);
  }
  uVar5 = (ulonglong)((byte)(param_3->field0_0x0).__padding1_917_ >> 1);
  if (bVar7) {
    uVar5 = *(ulonglong *)((longlong)&(param_3->field0_0x0).__rep_ + 8);
  }
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar6 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar6 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (param_1 <= uVar6) {
    if (uVar6 - param_1 < param_2) {
      param_2 = uVar6 - param_1;
    }
    if (param_4 <= uVar5) {
      if ((bVar1 & 1) == 0) {
        lVar4 = (longlong)&(this->field0_0x0).__rep_ + 1;
      }
      else {
        lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
      }
      if (uVar5 - param_4 < param_5) {
        param_5 = uVar5 - param_4;
      }
      uVar5 = param_2;
      if (param_5 < param_2) {
        uVar5 = param_5;
      }
      iVar2 = memcmp((uchar *)(lVar4 + param_1),(uchar *)(lVar3 + param_4),uVar5);
      if (iVar2 == 0) {
        iVar2 = 0;
        if (param_2 != param_5) {
          iVar2 = (uint)(param_5 <= param_2) * 2 + -1;
        }
      }
      return iVar2;
    }
  }
                    /* WARNING: Subroutine does not return */
  __1::__throw_out_of_range("string_view::substr");
}

