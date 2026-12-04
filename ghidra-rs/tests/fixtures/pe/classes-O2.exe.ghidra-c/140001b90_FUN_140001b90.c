
void FUN_140001b90(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 (*pauVar1) [16];
  
  pauVar1 = FUN_140004f20(0x10,param_2,param_3,param_4);
  FUN_140001bf0((undefined8 *)pauVar1,param_1,param_3,param_4);
                    /* WARNING: Subroutine does not return */
  FUN_140005180((longlong)pauVar1,&PTR_PTR_140055160,FUN_140002cc0,param_4);
}

