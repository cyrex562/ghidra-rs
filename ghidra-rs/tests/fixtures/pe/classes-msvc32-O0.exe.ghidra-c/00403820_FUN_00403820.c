
void __thiscall FUN_00403820(void *this,uint param_1)

{
  uint uVar1;
  
  uVar1 = std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size(this);
  std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::_Calculate_growth
            (param_1,*(uint *)((int)this + 0x14),uVar1);
  return;
}

