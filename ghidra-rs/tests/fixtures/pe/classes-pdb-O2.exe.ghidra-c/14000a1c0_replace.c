
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
replace(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,
       basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *param_3,
       ulong64 param_4,ulong64 param_5)

{
  byte bVar1;
  basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *pbVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  bVar1 = *(byte *)&(param_3->field0_0x0).__rep_;
  if ((bVar1 & 1) == 0) {
    uVar4 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar4 = *(ulonglong *)((longlong)&(param_3->field0_0x0).__rep_ + 8);
  }
  if (uVar4 < param_4) {
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range();
  }
  if ((bVar1 & 1) == 0) {
    lVar3 = (longlong)&(param_3->field0_0x0).__rep_ + 2;
  }
  else {
    lVar3 = *(longlong *)((longlong)&(param_3->field0_0x0).__rep_ + 0x10);
  }
  if (uVar4 - param_4 < param_5) {
    param_5 = uVar4 - param_4;
  }
  pbVar2 = replace(this,param_1,param_2,(wchar_t *)(lVar3 + param_4 * 2),param_5);
  return pbVar2;
}

