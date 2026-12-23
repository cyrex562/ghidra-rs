
basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> * __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::operator=
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          char param_1)

{
  char *pcVar1;
  
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    pcVar1 = (char *)((longlong)&(this->field0_0x0).__rep_ + 1);
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__rep,1>
          )0x2;
  }
  else {
    pcVar1 = *(char **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = 1;
  }
  *pcVar1 = param_1;
  pcVar1[1] = '\0';
  return this;
}

