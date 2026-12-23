
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::replace
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,ulong64 param_2,char *param_3)

{
  ulong64 uVar1;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *pbVar2;
  
  uVar1 = strlen(param_3);
  pbVar2 = replace(this,param_1,param_2,param_3,uVar1);
  return pbVar2;
}

