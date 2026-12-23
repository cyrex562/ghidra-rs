
long __cdecl
std::__1::`anonymous_namespace'::
as_integer_helper<long,std::__1::basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>,long_(*)(const_wchar_t_*,_wchar_t_**,_int)>
          (basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_> *param_1,
          basic_string<wchar_t,std::__1::char_traits<wchar_t>,std::__1::allocator<wchar_t>_>
          *param_2,ulong64 *param_3,int param_4,
          _func___cdecl_long_wchar_t_ptr_wchar_t_ptr_ptr_int *param_5)

{
  ulonglong uVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int *piVar6;
  ulonglong uVar7;
  uchar *puVar8;
  wchar_t *_Str;
  uchar *puVar9;
  ulong64 uVar10;
  bool bVar11;
  ulonglong uVar12;
  wchar_t *local_60;
  undefined8 local_58;
  ulonglong local_50;
  uchar *local_48;
  
  local_60 = (wchar_t *)0x0;
  if (((byte)(param_2->field0_0x0).__padding1_917_ & 1) == 0) {
    _Str = (wchar_t *)((longlong)&(param_2->field0_0x0).__rep_ + 2);
  }
  else {
    _Str = *(wchar_t **)((longlong)&(param_2->field0_0x0).__rep_ + 0x10);
  }
  piVar6 = _errno();
  iVar3 = *piVar6;
  piVar6 = _errno();
  *piVar6 = 0;
  uVar5 = wcstol(_Str,&local_60,param_4);
  puVar8 = (uchar *)(ulonglong)uVar5;
  piVar6 = _errno();
  iVar4 = *piVar6;
  *piVar6 = iVar3;
  if (iVar4 == 0x22) {
    bVar2 = *(byte *)&(param_1->field0_0x0).__rep_;
    if ((bVar2 & 1) == 0) {
      uVar10 = (ulong64)(bVar2 >> 1);
    }
    else {
      uVar10 = *(ulong64 *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
    }
    uVar1 = uVar10 + 0xe;
    if (uVar1 < 0xfffffffffffffff7) {
      puVar9 = *(uchar **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
      if (uVar1 < 0x17) {
        bVar11 = false;
        local_58 = CONCAT71(local_58._1_7_,(char)uVar1 * '\x02');
      }
      else {
        uVar7 = (uVar1 & 0xfffffffffffffff8) + 8;
        uVar12 = 0x1a;
        if (uVar7 != 0x18) {
          uVar12 = uVar7;
        }
        puVar8 = operator_new(uVar12);
        local_58 = uVar12 | 1;
        bVar11 = true;
        local_50 = uVar1;
        local_48 = puVar8;
      }
      if ((bVar2 & 1) == 0) {
        puVar9 = (uchar *)((longlong)&(param_1->field0_0x0).__rep_ + 1);
      }
      if (!bVar11) {
        puVar8 = (uchar *)((longlong)&local_58 + 1);
      }
      memmoveFast(puVar8,puVar9,uVar10);
      builtin_memcpy(puVar8 + uVar10,": out of range",0xf);
      puVar8 = (uchar *)((longlong)&local_58 + 1);
      if ((local_58 & 1) != 0) {
        puVar8 = local_48;
      }
                    /* WARNING: Subroutine does not return */
      __throw_out_of_range((char *)puVar8);
    }
  }
  else {
    if ((longlong)local_60 - (longlong)_Str != 0) {
      if (param_3 != (ulong64 *)0x0) {
        *param_3 = (longlong)local_60 - (longlong)_Str >> 1;
      }
      return uVar5;
    }
    bVar2 = *(byte *)&(param_1->field0_0x0).__rep_;
    if ((bVar2 & 1) == 0) {
      uVar10 = (ulong64)(bVar2 >> 1);
    }
    else {
      uVar10 = *(ulong64 *)((longlong)&(param_1->field0_0x0).__rep_ + 8);
    }
    uVar1 = uVar10 + 0xf;
    if (uVar1 < 0xfffffffffffffff7) {
      puVar9 = *(uchar **)((longlong)&(param_1->field0_0x0).__rep_ + 0x10);
      if (uVar1 < 0x17) {
        bVar11 = false;
        local_58 = CONCAT71(local_58._1_7_,(char)uVar1 * '\x02');
      }
      else {
        uVar7 = (uVar1 & 0xfffffffffffffff8) + 8;
        uVar12 = 0x1a;
        if (uVar7 != 0x18) {
          uVar12 = uVar7;
        }
        puVar8 = operator_new(uVar12);
        local_58 = uVar12 | 1;
        bVar11 = true;
        local_50 = uVar1;
        local_48 = puVar8;
      }
      if ((bVar2 & 1) == 0) {
        puVar9 = (uchar *)((longlong)&(param_1->field0_0x0).__rep_ + 1);
      }
      if (!bVar11) {
        puVar8 = (uchar *)((longlong)&local_58 + 1);
      }
      memmoveFast(puVar8,puVar9,uVar10);
      builtin_memcpy(puVar8 + uVar10,": no conversion",0x10);
      puVar8 = (uchar *)((longlong)&local_58 + 1);
      if ((local_58 & 1) != 0) {
        puVar8 = local_48;
      }
                    /* WARNING: Subroutine does not return */
      __throw_invalid_argument((char *)puVar8);
    }
  }
                    /* WARNING: Subroutine does not return */
  basic_string<char,std::__1::char_traits<char>,std::__1::allocator<char>_>::__throw_length_error();
}

