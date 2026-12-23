
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::insert
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          ulong64 param_1,char *param_2)

{
  ulong64 uVar1;
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *pbVar2;
  
  uVar1 = strlen(param_2);
  pbVar2 = insert(this,param_1,param_2,uVar1);
  return pbVar2;
}

