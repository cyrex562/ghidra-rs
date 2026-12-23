
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
operator=(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
         wchar_t param_1)

{
  wchar_t *pwVar1;
  
  if (((byte)(this->field0_0x0).__padding1_917_ & 1) == 0) {
    pwVar1 = (wchar_t *)((longlong)&(this->field0_0x0).__rep_ + 2);
    (this->field0_0x0).__padding1_917_ =
         (__compressed_pair_padding<std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::__rep,1>
          )0x2;
  }
  else {
    pwVar1 = *(wchar_t **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = 1;
  }
  *pwVar1 = param_1;
  pwVar1[1] = L'\0';
  return this;
}

