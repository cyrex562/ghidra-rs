
int FUN_140001a20(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 (*pauVar1) [16];
  
  if (param_1 % 5 == 4) {
    pauVar1 = FUN_140004f20(0x10,(ulonglong)(uint)((param_1 / 5) * 5),
                            (ulonglong)(longlong)param_1 >> 0x3f,param_4);
    *(int *)*pauVar1 = param_1;
    *(char **)(*pauVar1 + 8) = "risky";
                    /* WARNING: Subroutine does not return */
    FUN_140005180((longlong)pauVar1,&PTR_PTR_140055298,0,param_4);
  }
  return param_1 * 2;
}

