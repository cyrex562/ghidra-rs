
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::
__assign_external(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
                 char *param_1)

{
  ulong64 uVar1;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *pbVar2;
  
  uVar1 = strlen(param_1);
  pbVar2 = __assign_external(this,param_1,uVar1);
  return pbVar2;
}

