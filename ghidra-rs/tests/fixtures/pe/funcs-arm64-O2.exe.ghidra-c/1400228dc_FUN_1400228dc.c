
void FUN_1400228dc(int param_1,int param_2)

{
  code *pcVar1;
  
  if ((longlong)param_2 * (longlong)param_1 !=
      (longlong)(int)((longlong)param_2 * (longlong)param_1)) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x1400228fc);
    (*pcVar1)();
  }
  return;
}

