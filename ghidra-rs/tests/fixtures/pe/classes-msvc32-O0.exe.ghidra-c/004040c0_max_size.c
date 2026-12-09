
/* Library Function - Single Match
    public: unsigned int __thiscall std::basic_string<char,struct std::char_traits<char>,class
   std::allocator<char> >::max_size(void)const 
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

uint __thiscall
std::basic_string<char,std::char_traits<char>,std::allocator<char>_>::max_size
          (basic_string<char,std::char_traits<char>,std::allocator<char>_> *this)

{
  allocator<char> *paVar1;
  uint *puVar2;
  uint local_1c;
  uint local_18;
  uint local_14;
  uint local_10 [2];
  basic_string<char,std::char_traits<char>,std::allocator<char>_> *local_8;
  
  local_8 = this;
  paVar1 = (allocator<char> *)FUN_00403a50(this);
  local_10[0] = _Default_allocator_traits<std::allocator<char>_>::max_size(paVar1);
  local_10[1] = 0x10;
  puVar2 = _Max_value<unsigned_int>(local_10,local_10 + 1);
  local_14 = *puVar2;
  local_18 = local_14 - 1;
  local_1c = FUN_00402740();
  puVar2 = _Max_value<unsigned_int>(&local_1c,&local_18);
  return *puVar2;
}

