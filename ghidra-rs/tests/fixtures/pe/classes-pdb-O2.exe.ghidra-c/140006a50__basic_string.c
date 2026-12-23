
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::~basic_string
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this)

{
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    return;
  }
  operator_delete(*(void **)((longlong)&(this->field0_0x0).__rep_ + 0x10));
  return;
}

