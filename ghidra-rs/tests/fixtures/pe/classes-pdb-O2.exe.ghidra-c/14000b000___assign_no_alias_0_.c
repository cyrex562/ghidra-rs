
basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> * __thiscall
std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>::
__assign_no_alias<0>
          (basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_> *this,
          wchar_t *param_1,ulong64 param_2)

{
  uchar *puVar1;
  ulong64 uVar2;
  ulonglong uVar3;
  
  uVar3 = *(ulonglong *)&(this->field0_0x0).__rep_ & 0xfffffffffffffffe;
  if (param_2 < uVar3) {
    puVar1 = *(uchar **)((longlong)&(this->field0_0x0).__rep_ + 0x10);
    *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8) = param_2;
    memmoveFast(puVar1,(uchar *)param_1,param_2 * 2);
    puVar1 = puVar1 + param_2 * 2;
    puVar1[0] = '\0';
    puVar1[1] = '\0';
  }
  else {
    uVar2 = *(ulong64 *)((longlong)&(this->field0_0x0).__rep_ + 8);
    __grow_by_and_replace(this,uVar3 - 1,(param_2 - uVar3) + 1,uVar2,0,uVar2,param_2,param_1);
  }
  return this;
}

