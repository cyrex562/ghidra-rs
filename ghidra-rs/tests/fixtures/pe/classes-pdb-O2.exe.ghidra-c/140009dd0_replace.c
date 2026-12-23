
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
replace(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
       ulong64 param_1,ulong64 param_2,wchar_t *param_3)

{
  size_t sVar1;
  basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *pbVar2;
  
  sVar1 = wcslen(param_3);
  pbVar2 = replace(this,param_1,param_2,param_3,sVar1);
  return pbVar2;
}

