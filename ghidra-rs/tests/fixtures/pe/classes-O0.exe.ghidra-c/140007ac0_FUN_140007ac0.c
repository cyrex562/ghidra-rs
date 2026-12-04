
void FUN_140007ac0(int param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  ulonglong *puVar2;
  
  if (param_1 != 1) {
    puVar2 = (ulonglong *)FUN_140005ba0(*(undefined **)(param_2 + -0x38),param_2,param_3,param_4);
                    /* WARNING: Subroutine does not return */
    FUN_140002df0(puVar2);
  }
  LOCK();
  plVar1 = (longlong *)(param_2 + -0x58);
  *plVar1 = *plVar1 + -1;
  UNLOCK();
  if (*plVar1 == 0) {
    if (*(code **)(param_2 + -0x48) != (code *)0x0) {
      (**(code **)(param_2 + -0x48))(param_2 + 0x40);
    }
    FUN_140038fe0((undefined8 *)(param_2 + -0x60));
  }
  return;
}

