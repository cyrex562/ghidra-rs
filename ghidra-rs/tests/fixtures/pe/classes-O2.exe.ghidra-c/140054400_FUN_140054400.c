
bool FUN_140054400(char *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 uVar2;
  bool bVar3;
  
  bVar3 = false;
  if (*param_1 == '\0') {
    uVar2 = FUN_14004f620((PSRWLOCK)&DAT_14006f230);
    if ((int)uVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140036120("%s failed to acquire mutex","__cxa_guard_acquire",param_3,param_4);
    }
    while (bVar1 = param_1[1], (bVar1 & 2) != 0) {
      param_1[1] = bVar1 | 4;
      FUN_14004f6d0((PCONDITION_VARIABLE)&DAT_14006f238,(PSRWLOCK)&DAT_14006f230);
    }
    if (bVar1 != 1) {
      param_1[1] = '\x02';
    }
    uVar2 = FUN_14004f660((PSRWLOCK)&DAT_14006f230);
    if ((int)uVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140036120("%s failed to release mutex","__cxa_guard_acquire",param_3,param_4);
    }
    bVar3 = bVar1 != 1;
  }
  return bVar3;
}

