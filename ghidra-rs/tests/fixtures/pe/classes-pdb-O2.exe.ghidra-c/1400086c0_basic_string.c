
void __thiscall
std::__1::basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::basic_string
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *this,
          basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1,
          allocator<char> *param_2)

{
  undefined8 uVar1;
  
  if (((byte)(param_1->field0_0x0).__padding1_917_ & 1) == 0) {
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 0x10) =
         *(undefined8 *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
    uVar1 = *(undefined8 *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
    *(undefined8 *)&(this->field0_0x0).__padding1_917_ =
         *(undefined8 *)&(param_1->field0_0x0).__padding1_917_;
    *(undefined8 *)((longlong)&(this->field0_0x0).__rep_ + 8) = uVar1;
    return;
  }
  __init_copy_ctor_external
            (this,*(char **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10),
             *(ulong64 *)((longlong)&(param_1->field0_0x0).__rep_ + 8));
  return;
}

