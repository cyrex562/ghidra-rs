
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::insert
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1,wchar_t *param_2,ulong64 param_3)

{
  wchar_t *pwVar1;
  byte bVar2;
  ulong64 uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  
  bVar2 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar2 & 1) == 0) {
    uVar5 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar5 < param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  uVar3 = 10;
  if ((bVar2 & 1) != 0) {
    uVar3 = (*(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe) - 1;
  }
  if (uVar3 - uVar5 < param_3) {
    __grow_by_and_replace(this,uVar3,(uVar5 + param_3) - uVar3,uVar5,param_1,0,param_3,param_2);
  }
  else if (param_3 != 0) {
    if ((*(ulonglong *)&(this->field0_0x0).__rep_ & 1) == 0) {
      lVar4 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar4 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    if (uVar5 - param_1 != 0) {
      uVar3 = 0;
      if (param_2 < (wchar_t *)(lVar4 + uVar5 * 2)) {
        uVar3 = param_3;
      }
      pwVar1 = (wchar_t *)(lVar4 + param_1 * 2);
      if (param_2 < pwVar1) {
        uVar3 = 0;
      }
      param_2 = param_2 + uVar3;
      memmoveFast((uchar *)(pwVar1 + param_3),(uchar *)pwVar1,(uVar5 - param_1) * 2);
    }
    memmoveFast((uchar *)(lVar4 + param_1 * 2),(uchar *)param_2,param_3 * 2);
    lVar6 = uVar5 + param_3;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)lVar6 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar6;
    }
    *(undefined2 *)(lVar4 + lVar6 * 2) = 0;
  }
  return this;
}

