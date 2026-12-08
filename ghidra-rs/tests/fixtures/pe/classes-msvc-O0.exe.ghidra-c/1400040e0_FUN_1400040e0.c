
void FUN_1400040e0(basic_string<char,std::char_traits<char>,std::allocator<char>_> *param_1,
                  __uint64 param_2)

{
  __uint64 _Var1;
  
  _Var1 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(param_1);
  std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::_Calculate_growth
            (param_2,*(__uint64 *)(param_1 + 0x18),_Var1);
  return;
}

