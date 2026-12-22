
/* WARNING: Removing unreachable block (ram,0x0043f21c) */

longlong __strcpy_chk(longlong param_1,longlong param_2,longlong param_3)

{
  code *pcVar1;
  longlong lVar2;
  
  lVar2 = 0;
  if (param_3 == 0) goto LAB_0043f250;
  do {
    if (*(char *)(param_2 + lVar2) == '\0') goto LAB_0043f250;
    *(char *)(param_1 + lVar2) = *(char *)(param_2 + lVar2);
    lVar2 = lVar2 + 1;
  } while (param_3 != lVar2);
  do {
    pcVar1 = (code *)sw_trap(5);
    (*pcVar1)();
LAB_0043f250:
  } while (lVar2 == param_3);
  *(undefined1 *)(param_1 + lVar2) = 0;
  return param_1;
}

