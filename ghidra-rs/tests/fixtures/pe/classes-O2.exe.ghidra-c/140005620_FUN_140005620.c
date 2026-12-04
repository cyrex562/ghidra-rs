
void FUN_140005620(int param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  longlong lVar2;
  ulonglong *puVar3;
  
  if (param_1 != 1) {
    puVar3 = (ulonglong *)FUN_140003190(*(undefined **)(param_2 + -0x38),param_2,param_3,param_4);
                    /* WARNING: Subroutine does not return */
    FUN_140001c20(puVar3);
  }
  lVar2 = *(longlong *)(param_2 + -0x58);
  if (lVar2 != 0) {
    LOCK();
    plVar1 = (longlong *)(lVar2 + -0x98);
    *plVar1 = *plVar1 + -1;
    UNLOCK();
    if (*plVar1 == 0) {
      if (*(code **)(lVar2 + -0x88) != (code *)0x0) {
        (**(code **)(lVar2 + -0x88))(lVar2);
      }
      FUN_140036590((undefined8 *)(lVar2 + -0xa0));
    }
  }
  FUN_140036590((undefined8 *)(param_2 + -0x60));
  return;
}

