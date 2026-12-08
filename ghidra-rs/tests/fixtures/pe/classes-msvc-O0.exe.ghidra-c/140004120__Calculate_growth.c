
/* Library Function - Single Match
    private: static unsigned __int64 __cdecl std::basic_string<char,struct
   std::char_traits<char>,class std::allocator<char> >::_Calculate_growth(unsigned __int64,unsigned
   __int64,unsigned __int64)
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

__uint64 __cdecl
std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::_Calculate_growth
          (__uint64 param_1,__uint64 param_2,__uint64 param_3)

{
  __uint64 *p_Var1;
  ulonglong local_18;
  __uint64 local_10 [2];
  
  local_18 = param_1 | 0xf;
  if ((local_18 <= param_3) && (param_2 <= param_3 - param_2 / 2)) {
    local_10[0] = param_2 + param_2 / 2;
    p_Var1 = _Max_value<unsigned___int64>(&local_18,local_10);
    param_3 = *p_Var1;
  }
  return param_3;
}

