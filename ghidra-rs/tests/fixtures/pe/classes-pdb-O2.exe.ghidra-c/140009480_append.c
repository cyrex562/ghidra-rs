
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::append
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t *param_1)

{
  ulonglong uVar1;
  size_t sVar2;
  ulong64 uVar3;
  ulong64 uVar4;
  longlong lVar5;
  longlong lVar6;
  
  sVar2 = wcslen(param_1);
  uVar1 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar3 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar3 = (uVar1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar1 & 1) == 0) {
    uVar4 = (ulong64)((uint)(uVar1 >> 1) & 0x7f);
  }
  else {
    uVar4 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar3 - uVar4 < sVar2) {
    __grow_by_and_replace(this,uVar3,(sVar2 - uVar3) + uVar4,uVar4,uVar4,0,sVar2,param_1);
  }
  else if (sVar2 != 0) {
    if ((uVar1 & 1) == 0) {
      lVar6 = (longlong)&(this->field0_0x0).__rep_ + 2;
    }
    else {
      lVar6 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast((uchar *)(lVar6 + uVar4 * 2),(uchar *)param_1,sVar2 * 2);
    lVar5 = uVar4 + sVar2;
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)lVar5 * '\x02');
    }
    else {
      *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 8) = lVar5;
    }
    *(undefined2 *)(lVar6 + lVar5 * 2) = 0;
  }
  return this;
}

