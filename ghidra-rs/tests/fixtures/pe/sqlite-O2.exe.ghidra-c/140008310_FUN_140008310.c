
undefined8 FUN_140008310(undefined8 param_1,double *param_2)

{
  ulonglong local_18;
  
  (*(code *)PTR_GetSystemTimeAsFileTime_14011c2d8)(&local_18);
  *param_2 = (double)(local_18 / 10000 + 0xb5310d9cba00) / 86400000.0;
  return 0;
}

