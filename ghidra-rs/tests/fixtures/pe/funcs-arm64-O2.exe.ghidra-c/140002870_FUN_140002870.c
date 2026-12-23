
void FUN_140002870(undefined8 *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  code *pcVar1;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)SoftwareBreakpoint(1,0x14000288c);
    (*pcVar1)();
  }
  FUN_140002b18(param_1,param_2,param_3);
  return;
}

