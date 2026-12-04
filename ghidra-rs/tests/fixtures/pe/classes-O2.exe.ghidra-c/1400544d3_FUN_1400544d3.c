
void FUN_1400544d3(undefined1 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 uVar2;
  char *pcVar3;
  
  *param_1 = 1;
  uVar2 = FUN_14004f620((PSRWLOCK)&DAT_14006f230);
  if ((int)uVar2 != 0) {
    pcVar3 = "%s failed to acquire mutex";
LAB_14005454c:
                    /* WARNING: Subroutine does not return */
    FUN_140036120(pcVar3,"__cxa_guard_release",param_3,param_4);
  }
  bVar1 = param_1[1];
  param_1[1] = 1;
  uVar2 = FUN_14004f660((PSRWLOCK)&DAT_14006f230);
  if ((int)uVar2 != 0) {
                    /* WARNING: Subroutine does not return */
    FUN_140036120("%s failed to release mutex","__cxa_guard_release",param_3,param_4);
  }
  if ((bVar1 & 4) != 0) {
    uVar2 = FUN_14004f6b0((PCONDITION_VARIABLE)&DAT_14006f238);
    if ((int)uVar2 != 0) {
      pcVar3 = "%s failed to broadcast";
      goto LAB_14005454c;
    }
  }
  return;
}

