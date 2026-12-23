
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
__assign_external(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                  *this,wchar_t *param_1,ulong64 param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uchar *puVar3;
  ulong64 uVar4;
  
  uVar1 = *(ulonglong *)&(this->field0_0x0).__rep_;
  uVar2 = 10;
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) != 0) {
    uVar2 = (uVar1 & 0xfffffffffffffffe) - 1;
  }
  if (param_2 < uVar2 || param_2 - uVar2 == 0) {
    if ((uVar1 & 1) == 0) {
      puVar3 = (uchar *)((longlong)&(this->field0_0x0).__rep_ + 2);
    }
    else {
      puVar3 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    }
    memmoveFast(puVar3,(uchar *)param_1,param_2 * 2);
    if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
      (this->field0_0x0).__padding1_917_ =
           (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
            )((char)param_2 * '\x02');
    }
    else {
      *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
    }
    (puVar3 + param_2 * 2)[0] = '\0';
    (puVar3 + param_2 * 2)[1] = '\0';
  }
  else {
    if ((uVar1 & 1) == 0) {
      uVar4 = (ulong64)((uint)(uVar1 >> 1) & 0x7f);
    }
    else {
      uVar4 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
    }
    __grow_by_and_replace(this,uVar2,param_2 - uVar2,uVar4,0,uVar4,param_2,param_1);
  }
  return this;
}

