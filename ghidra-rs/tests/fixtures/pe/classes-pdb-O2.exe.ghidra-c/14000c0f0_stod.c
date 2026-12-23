
double __cdecl
std::__1::stod(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
               *param_1,ulong64 *param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  wchar_t *_Str;
  double dVar4;
  wchar_t *local_58;
  undefined1 local_50;
  char local_4f [39];
  
  local_58 = (wchar_t *)0x0;
  if (((byte)(param_1->field0_0x0).__padding1_917_ & 1) == 0) {
    _Str = (wchar_t *)((longlong)&(param_1->field0_0x0).__rep_ + 2);
  }
  else {
    _Str = *(wchar_t **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  dVar4 = wcstod(_Str,&local_58);
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_50 = 0x24;
    builtin_strncpy(local_4f,"stod: out of range",0x13);
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range(local_4f);
  }
  if ((longlong)local_58 - (longlong)_Str == 0) {
    local_50 = 0x26;
    builtin_strncpy(local_4f,"stod: no conversion",0x14);
                    /* WARNING: Subroutine does not return */
    __throw_invalid_argument(local_4f);
  }
  if (param_2 != (ulong64 *)0x0) {
    *param_2 = (longlong)local_58 - (longlong)_Str >> 1;
  }
  return dVar4;
}

