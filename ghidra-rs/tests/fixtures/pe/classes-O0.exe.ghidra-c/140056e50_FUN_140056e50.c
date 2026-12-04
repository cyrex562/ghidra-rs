
bool FUN_140056e50(char *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 uVar2;
  bool bVar3;
  
  bVar3 = false;
  if (*param_1 == '\0') {
    uVar2 = FUN_140052070((PSRWLOCK)&DAT_140072230);
    if ((int)uVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140038b70("%s failed to acquire mutex","__cxa_guard_acquire",param_3,param_4);
    }
    while (bVar1 = param_1[1], (bVar1 & 2) != 0) {
      param_1[1] = bVar1 | 4;
      FUN_140052120((PCONDITION_VARIABLE)&DAT_140072238,(PSRWLOCK)&DAT_140072230);
    }
    if (bVar1 != 1) {
      param_1[1] = '\x02';
    }
    uVar2 = FUN_1400520b0((PSRWLOCK)&DAT_140072230);
    if ((int)uVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140038b70("%s failed to release mutex","__cxa_guard_acquire",param_3,param_4);
    }
    bVar3 = bVar1 != 1;
  }
  return bVar3;
}

