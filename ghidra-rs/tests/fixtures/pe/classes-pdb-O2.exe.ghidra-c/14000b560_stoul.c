
ulong __cdecl
std::__1::stoul(basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1,
               ulong64 *param_2,int param_3)

{
  int iVar1;
  int iVar2;
  ulong uVar3;
  int *piVar4;
  char *_Str;
  char *local_50;
  undefined1 local_48;
  char local_47 [23];
  
  local_50 = (char *)0x0;
  if (((byte)(param_1->field0_0x0).__padding1_917_ & 1) == 0) {
    _Str = (char *)((longlong)&(param_1->field0_0x0).__rep_ + 1);
  }
  else {
    _Str = *(char **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  piVar4 = _errno();
  iVar1 = *piVar4;
  piVar4 = _errno();
  *piVar4 = 0;
  uVar3 = strtoul(_Str,&local_50,param_3);
  piVar4 = _errno();
  iVar2 = *piVar4;
  *piVar4 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x26;
    builtin_strncpy(local_47,"stoul: out of range",0x14);
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range(local_47);
  }
  if ((longlong)local_50 - (longlong)_Str == 0) {
    local_48 = 0x28;
    builtin_strncpy(local_47,"stoul: no conversion",0x15);
                    /* WARNING: Subroutine does not return */
    __throw_invalid_argument(local_47);
  }
  if (param_2 != (ulong64 *)0x0) {
    *param_2 = (longlong)local_50 - (longlong)_Str;
  }
  return uVar3;
}

