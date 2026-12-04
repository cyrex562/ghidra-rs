
void FUN_140056fb1(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 uVar2;
  char *pcVar3;
  
  uVar2 = FUN_140052070((PSRWLOCK)&DAT_140072230);
  if ((int)uVar2 != 0) {
    pcVar3 = "%s failed to acquire mutex";
LAB_140057027:
                    /* WARNING: Subroutine does not return */
    FUN_140038b70(pcVar3,"__cxa_guard_abort",param_3,param_4);
  }
  bVar1 = *(byte *)(param_1 + 1);
  *(undefined1 *)(param_1 + 1) = 0;
  uVar2 = FUN_1400520b0((PSRWLOCK)&DAT_140072230);
  if ((int)uVar2 != 0) {
                    /* WARNING: Subroutine does not return */
    FUN_140038b70("%s failed to release mutex","__cxa_guard_abort",param_3,param_4);
  }
  if ((bVar1 & 4) != 0) {
    uVar2 = FUN_140052100((PCONDITION_VARIABLE)&DAT_140072238);
    if ((int)uVar2 != 0) {
      pcVar3 = "%s failed to broadcast";
      goto LAB_140057027;
    }
  }
  return;
}

