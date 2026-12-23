
ulong64 __cdecl
std::__1::stoull(basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
                 *param_1,ulong64 *param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  ulong64 uVar4;
  longlong lVar5;
  longlong local_50;
  undefined1 local_48;
  char local_47 [23];
  
  local_50 = 0;
  if (((byte)(param_1->field0_0x0).__padding1_917_ & 1) == 0) {
    lVar5 = (longlong)&(param_1->field0_0x0).__rep_ + 2;
  }
  else {
    lVar5 = *(longlong *)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
  }
  piVar3 = _errno();
  iVar1 = *piVar3;
  piVar3 = _errno();
  *piVar3 = 0;
  uVar4 = wcstoull(lVar5,&local_50,param_3);
  piVar3 = _errno();
  iVar2 = *piVar3;
  *piVar3 = iVar1;
  if (iVar2 == 0x22) {
    local_48 = 0x28;
    builtin_strncpy(local_47,"stoull: out of range",0x15);
                    /* WARNING: Subroutine does not return */
    __throw_out_of_range(local_47);
  }
  if (local_50 - lVar5 == 0) {
    local_48 = 0x2a;
    builtin_strncpy(local_47,"stoull: no conversion",0x16);
                    /* WARNING: Subroutine does not return */
    __throw_invalid_argument(local_47);
  }
  if (param_2 != (ulong64 *)0x0) {
    *param_2 = local_50 - lVar5 >> 1;
  }
  return uVar4;
}

