
/* Library Function - Single Match
    public: unsigned __int64 __cdecl std::basic_string<char,struct std::char_traits<char>,class
   std::allocator<char> >::max_size(void)const __ptr64
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

__uint64 __thiscall
std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size
          (basic_string<char,std::char_traits<char>,std::allocator<char>_> *this)

{
  __uint64 *p_Var1;
  __uint64 local_38;
  __uint64 local_30;
  __uint64 local_28;
  __uint64 local_20;
  __uint64 local_18 [3];
  
  FUN_140004420(this);
  local_30 = FUN_140004ba0();
  local_38 = 0x10;
  p_Var1 = _Max_value<unsigned___int64>(&local_30,&local_38);
  local_28 = *p_Var1;
  local_20 = local_28 - 1;
  local_18[0] = FUN_140002c00();
  p_Var1 = _Min_value<unsigned___int64>(local_18,&local_20);
  return *p_Var1;
}

