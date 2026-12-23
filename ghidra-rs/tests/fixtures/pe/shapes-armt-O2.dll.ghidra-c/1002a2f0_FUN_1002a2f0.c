
void FUN_1002a2f0(uint param_1,int param_2)

{
  code *pcVar1;
  
  if (((0x7fffffff < param_1) && (param_2 == -0x80000000)) ||
     ((int)((ulonglong)((longlong)(int)param_1 * (longlong)param_2) >> 0x20) !=
      (int)(param_2 * param_1) >> 0x1f)) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfe,0x1002a318);
    (*pcVar1)();
  }
  return;
}

