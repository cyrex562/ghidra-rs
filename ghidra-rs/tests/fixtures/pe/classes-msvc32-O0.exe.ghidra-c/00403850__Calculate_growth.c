
/* Library Function - Single Match
    private: static unsigned int __cdecl std::basic_string<char,struct std::char_traits<char>,class
   std::allocator<char> >::_Calculate_growth(unsigned int,unsigned int,unsigned int)
   
   Libraries: Visual Studio 2019 Debug, Visual Studio 2019 Release */

uint __cdecl
std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::_Calculate_growth
          (uint param_1,uint param_2,uint param_3)

{
  uint *puVar1;
  uint local_c;
  uint local_8;
  
  local_8 = param_1 | 0xf;
  if ((local_8 <= param_3) && (param_2 <= param_3 - (param_2 >> 1))) {
    local_c = (param_2 >> 1) + param_2;
    puVar1 = _Max_value<unsigned_int>(&local_8,&local_c);
    param_3 = *puVar1;
  }
  return param_3;
}

