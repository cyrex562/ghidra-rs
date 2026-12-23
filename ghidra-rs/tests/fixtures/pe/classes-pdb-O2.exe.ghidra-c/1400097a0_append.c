
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::append
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
          *param_1,ulong64 param_2,ulong64 param_3)

{
  wchar_t *pwVar1;
  byte bVar2;
  ulonglong uVar3;
  ulong64 uVar4;
  longlong lVar5;
  ulong64 uVar6;
  longlong lVar7;
  
  bVar2 = *(byte *)&(param_1->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar3 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
  }
  if (uVar3 < param_2) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if ((bVar2 & 1) == 0) {
    lVar5 = (longlong)&(param_1->field0_0x0).__rep_ + 2;
  }
  else {
    lVar5 = *(longlong *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  if (uVar3 - param_2 < param_3) {
    param_3 = uVar3 - param_2;
  }
  uVar3 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar4 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar4 = (uVar3 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar3 & 1) == 0) {
    uVar6 = (ulong64)((uint)(uVar3 >> 1) & 0x7f);
  }
  else {
    uVar6 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  pwVar1 = (wchar_t *)(lVar5 + param_2 * 2);
  if (uVar4 - uVar6 < param_3) {
    __grow_by_and_replace(this,uVar4,(param_3 - uVar4) + uVar6,uVar6,uVar6,0,param_3,pwVar1);
  }
  else if (param_3 != 0) {
    if ((uVar3 & 1) == 0) {
      lVar5 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar5 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast((uchar *)(lVar5 + uVar6 * 2),(uchar *)pwVar1,param_3 * 2);
    lVar7 = uVar6 + param_3;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)lVar7 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar7;
    }
    *(undefined2 *)(lVar5 + lVar7 * 2) = 0;
  }
  return this;
}

