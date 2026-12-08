
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined1 * FUN_140001620(undefined1 *param_1,longlong *param_2,longlong *param_3)

{
  longlong lVar1;
  longlong *plVar2;
  undefined1 *puVar3;
  longlong local_38;
  longlong local_30;
  ulonglong local_28;
  
  local_28 = DAT_1400070c0 ^ (ulonglong)&local_38;
  local_38 = *param_2 + *param_3;
  local_30 = param_2[1] + param_3[1];
  plVar2 = &local_38;
  puVar3 = param_1;
  for (lVar1 = 0x10; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = *(undefined1 *)plVar2;
    plVar2 = (longlong *)((longlong)plVar2 + 1);
    puVar3 = puVar3 + 1;
  }
  return param_1;
}

