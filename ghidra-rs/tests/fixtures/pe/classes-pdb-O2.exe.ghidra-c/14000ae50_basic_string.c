
void __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
basic_string(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
             *this,basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                   *param_1,allocator<wchar_t> *param_2)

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
            (this,*(wchar_t **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10),
             *(ulong64 *)((longlong)&(param_1->field0_0x0).__rep_ + 8));
  return;
}

