
void FUN_140008f70(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 (*pauVar1) [16];
  
  pauVar1 = FUN_140007930(0x10,param_2,param_3,param_4);
  FUN_140008e70((undefined8 *)pauVar1,param_1,param_3,param_4);
                    /* WARNING: Subroutine does not return */
  FUN_140007b90((longlong)pauVar1,&PTR_PTR_140058958,FUN_140005770,param_4);
}

