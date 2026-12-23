
float16 * __cdecl
std::__1::stold(float16 *__return_storage_ptr__,
               basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1,
               ulong64 *param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  char *pcVar4;
  float16 local_78;
  unkbyte10 local_5c;
  char *local_50;
  undefined1 local_48;
  char local_47 [23];
  
  local_50 = (char *)0x0;
  if (((byte)(param_1->field0_0x0).__padding1_917_ & 1) == 0) {
    pcVar4 = (char *)((longlong)&(param_1->field0_0x0).__rep_ + 1);
  }
  else {
    pcVar4 = *(char **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  __strtold(&local_78,pcVar4,&local_50);
  local_5c = local_78._0_10_;
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x26;
    builtin_strncpy(local_47,"stold: out of range",0x14);
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range(local_47);
  }
  if ((longlong)local_50 - (longlong)pcVar4 == 0) {
    local_48 = 0x28;
    builtin_strncpy(local_47,"stold: no conversion",0x15);
                    /* WARNING: Subroutine does not return */
    __throw_invalid_argument(local_47);
  }
  if (param_2 != (ulong64 *)0x0) {
    *param_2 = (longlong)local_50 - (longlong)pcVar4;
  }
  *(unkbyte10 *)__return_storage_ptr__ = local_5c;
  return __return_storage_ptr__;
}

