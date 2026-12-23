
undefined8 FUN_1400083a0(undefined8 param_1,longlong *param_2)

{
  ulonglong local_18;
  
  (*(code *)PTR_GetSystemTimeAsFileTime_14011c2d8)(&local_18);
  *param_2 = local_18 / 10000 + 0xb5310d9cba00;
  return 0;
}

