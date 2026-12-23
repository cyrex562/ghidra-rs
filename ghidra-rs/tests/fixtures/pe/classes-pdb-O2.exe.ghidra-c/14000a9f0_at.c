
wchar_t * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::at
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          ulong64 param_1)

{
  byte bVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  bVar1 = *(byte *)&(this->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)((longlong)&(this->field0_0x0).__rep_ + 8);
  }
  if (uVar3 <= param_1) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if ((bVar1 & 1) == 0) {
    lVar2 = (longlong)&(this->field0_0x0).__rep_ + 2;
  }
  else {
    lVar2 = *(longlong *)((longlong)&(this->field0_0x0).__rep_ + 0x10);
  }
  return (wchar_t *)(lVar2 + param_1 * 2);
}

